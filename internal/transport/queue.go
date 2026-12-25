// Package transport carries batches to nucleusd: a bounded queue that never
// blocks the harvest loop (SRS NFR-2) and a gRPC client that streams the
// queue's batches and reads directives back (FR-4.1, FR-4.2).
package transport

import (
	"context"
	"sync"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// Queue is a fixed-capacity FIFO of batches. When it is full the oldest batch
// is overwritten and counted, so a nucleusd outage costs bounded memory and
// never stalls the producer. It is safe for concurrent use.
type Queue struct {
	mu      sync.Mutex
	buf     []*autonomav1.ReceptorTelemetryBatch // ring of fixed length
	head    int                                  // index of the oldest batch
	n       int                                  // batches held
	dropped uint64

	// ready holds a token whenever the queue may be non-empty. A waiting Pop
	// consumes it, and a Pop that leaves batches behind puts it back, so
	// several consumers all wake up.
	ready chan struct{}
}

// NewQueue returns a queue that holds up to capacity batches. A capacity
// below 1 is treated as 1.
func NewQueue(capacity int) *Queue {
	capacity = max(capacity, 1)
	return &Queue{
		buf:   make([]*autonomav1.ReceptorTelemetryBatch, capacity),
		ready: make(chan struct{}, 1),
	}
}

// Push appends b at the tail. If the queue is full the oldest batch is
// dropped and counted.
func (q *Queue) Push(b *autonomav1.ReceptorTelemetryBatch) {
	q.mu.Lock()
	if q.n == len(q.buf) {
		q.buf[q.head] = nil
		q.head = (q.head + 1) % len(q.buf)
		q.n--
		q.dropped++
	}
	q.buf[(q.head+q.n)%len(q.buf)] = b
	q.n++
	q.mu.Unlock()
	q.signal()
}

// PushFront puts b back at the head, for a batch that was popped but never
// delivered. If the queue is full, b is older than every batch in it and is
// the one dropped and counted.
func (q *Queue) PushFront(b *autonomav1.ReceptorTelemetryBatch) {
	q.mu.Lock()
	if q.n == len(q.buf) {
		q.dropped++
		q.mu.Unlock()
		return
	}
	q.head = (q.head - 1 + len(q.buf)) % len(q.buf)
	q.buf[q.head] = b
	q.n++
	q.mu.Unlock()
	q.signal()
}

// Pop removes and returns the oldest batch, waiting until there is one. It
// returns ctx's error, and takes nothing out of the queue, once ctx is done.
func (q *Queue) Pop(ctx context.Context) (*autonomav1.ReceptorTelemetryBatch, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q.mu.Lock()
		if q.n > 0 {
			b := q.buf[q.head]
			q.buf[q.head] = nil
			q.head = (q.head + 1) % len(q.buf)
			q.n--
			more := q.n > 0
			q.mu.Unlock()
			if more {
				q.signal()
			}
			return b, nil
		}
		q.mu.Unlock()

		select {
		case <-q.ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Dropped returns how many batches were dropped because the queue was full.
func (q *Queue) Dropped() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped
}

// Len returns the number of queued batches.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.n
}

func (q *Queue) signal() {
	select {
	case q.ready <- struct{}{}:
	default:
	}
}
