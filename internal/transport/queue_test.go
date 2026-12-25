package transport

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

func seqBatch(n uint64) *autonomav1.ReceptorTelemetryBatch {
	return &autonomav1.ReceptorTelemetryBatch{SequenceNo: n}
}

// popSeqs pops until the queue is empty and returns the sequence numbers.
func popSeqs(t *testing.T, q *Queue) []uint64 {
	t.Helper()
	var got []uint64
	for q.Len() > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		b, err := q.Pop(ctx)
		cancel()
		if err != nil {
			t.Fatalf("Pop: %v", err)
		}
		got = append(got, b.GetSequenceNo())
	}
	return got
}

func equalSeqs(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestQueueDropsOldest(t *testing.T) {
	q := NewQueue(3)
	for i := uint64(1); i <= 5; i++ {
		q.Push(seqBatch(i))
	}
	if got := q.Dropped(); got != 2 {
		t.Errorf("Dropped = %d, want 2", got)
	}
	if got := q.Len(); got != 3 {
		t.Errorf("Len = %d, want 3", got)
	}
	if got, want := popSeqs(t, q), []uint64{3, 4, 5}; !equalSeqs(got, want) {
		t.Errorf("popped %v, want the newest %v", got, want)
	}
	if got := q.Dropped(); got != 2 {
		t.Errorf("Dropped after draining = %d, want 2 (cumulative)", got)
	}

	// The ring keeps working after wrapping around.
	for i := uint64(6); i <= 9; i++ {
		q.Push(seqBatch(i))
	}
	if got, want := popSeqs(t, q), []uint64{7, 8, 9}; !equalSeqs(got, want) {
		t.Errorf("popped %v after wrap, want %v", got, want)
	}
	if got := q.Dropped(); got != 3 {
		t.Errorf("Dropped = %d, want 3", got)
	}
}

func TestQueueCapacityBelowOneIsOne(t *testing.T) {
	for _, capacity := range []int{0, -4} {
		q := NewQueue(capacity)
		q.Push(seqBatch(1))
		q.Push(seqBatch(2))
		if got, want := popSeqs(t, q), []uint64{2}; !equalSeqs(got, want) {
			t.Errorf("capacity %d: popped %v, want %v", capacity, got, want)
		}
	}
}

func TestQueuePushFront(t *testing.T) {
	q := NewQueue(4)
	q.Push(seqBatch(2))
	q.Push(seqBatch(3))
	q.PushFront(seqBatch(1))
	if got, want := popSeqs(t, q), []uint64{1, 2, 3}; !equalSeqs(got, want) {
		t.Errorf("popped %v, want %v (PushFront goes to the head)", got, want)
	}
	if q.Dropped() != 0 {
		t.Errorf("Dropped = %d, want 0", q.Dropped())
	}

	// A batch pushed back into a full queue is older than everything in it,
	// so it is the one that goes, and it is counted.
	for i := uint64(2); i <= 5; i++ {
		q.Push(seqBatch(i))
	}
	q.PushFront(seqBatch(1))
	if got := q.Dropped(); got != 1 {
		t.Errorf("Dropped = %d, want 1", got)
	}
	if got, want := popSeqs(t, q), []uint64{2, 3, 4, 5}; !equalSeqs(got, want) {
		t.Errorf("popped %v, want %v (the queued batches survive)", got, want)
	}

	// The ring still works after the head moved backwards.
	q.Push(seqBatch(6))
	q.PushFront(seqBatch(5))
	q.Push(seqBatch(7))
	if got, want := popSeqs(t, q), []uint64{5, 6, 7}; !equalSeqs(got, want) {
		t.Errorf("popped %v, want %v", got, want)
	}
}

func TestQueuePopBlocksUntilPush(t *testing.T) {
	q := NewQueue(2)
	got := make(chan uint64, 1)
	go func() {
		b, err := q.Pop(context.Background())
		if err != nil {
			t.Errorf("Pop: %v", err)
			return
		}
		got <- b.GetSequenceNo()
	}()

	select {
	case seq := <-got:
		t.Fatalf("Pop returned %d from an empty queue", seq)
	case <-time.After(30 * time.Millisecond):
	}
	q.Push(seqBatch(9))
	select {
	case seq := <-got:
		if seq != 9 {
			t.Errorf("Pop = %d, want 9", seq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Pop did not wake after Push")
	}
}

func TestQueuePopHonorsContextWithoutLosingBatches(t *testing.T) {
	q := NewQueue(2)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := q.Pop(ctx)
		errc <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Pop error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Pop ignored the context")
	}

	// A canceled context never takes a batch out of the queue.
	q.Push(seqBatch(1))
	if b, err := q.Pop(ctx); err == nil {
		t.Errorf("Pop with a canceled context returned batch %d", b.GetSequenceNo())
	}
	if got := q.Len(); got != 1 {
		t.Errorf("Len = %d, want the batch still queued", got)
	}
}

func TestQueueConcurrentAccounting(t *testing.T) {
	const (
		producers = 4
		perProd   = 500
		capacity  = 8
	)
	q := NewQueue(capacity)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var popped sync.WaitGroup
	var mu sync.Mutex
	taken := 0
	for range 2 {
		popped.Add(1)
		go func() {
			defer popped.Done()
			for {
				if _, err := q.Pop(ctx); err != nil {
					return
				}
				mu.Lock()
				taken++
				mu.Unlock()
			}
		}()
	}

	var wg sync.WaitGroup
	for p := range producers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perProd {
				q.Push(seqBatch(uint64(p*perProd + i)))
			}
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(2 * time.Second)
	for q.Len() > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	popped.Wait()

	mu.Lock()
	defer mu.Unlock()
	if got := uint64(taken) + q.Dropped() + uint64(q.Len()); got != producers*perProd {
		t.Errorf("popped %d + dropped %d + queued %d = %d, want %d pushed", taken, q.Dropped(), q.Len(), got, producers*perProd)
	}
}
