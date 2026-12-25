package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// eventually polls cond until it holds or the timeout passes.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// fakeNucleus is an in-memory NucleusIngress that can be stopped and started
// again. While it is stopped, dialing fails like a refused connection.
type fakeNucleus struct {
	autonomav1.UnimplementedNucleusIngressServer

	mu          sync.Mutex
	lis         *bufconn.Listener
	srv         *grpc.Server
	got         []*autonomav1.ReceptorTelemetryBatch
	directive   *autonomav1.NucleusDirective // sent first on every stream
	streams     int
	failedDials int
}

func newFakeNucleus(t *testing.T, directive *autonomav1.NucleusDirective) *fakeNucleus {
	t.Helper()
	n := &fakeNucleus{directive: directive}
	n.start()
	t.Cleanup(n.stop)
	return n
}

func (n *fakeNucleus) start() {
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	autonomav1.RegisterNucleusIngressServer(srv, n)
	go func() { _ = srv.Serve(lis) }()
	n.mu.Lock()
	n.lis, n.srv = lis, srv
	n.mu.Unlock()
}

func (n *fakeNucleus) stop() {
	n.mu.Lock()
	srv := n.srv
	n.lis, n.srv = nil, nil
	n.mu.Unlock()
	if srv != nil {
		srv.Stop()
	}
}

func (n *fakeNucleus) dial(ctx context.Context, _ string) (net.Conn, error) {
	n.mu.Lock()
	lis := n.lis
	if lis == nil {
		n.failedDials++
	}
	n.mu.Unlock()
	if lis == nil {
		return nil, errors.New("connection refused")
	}
	return lis.DialContext(ctx)
}

func (n *fakeNucleus) StreamTelemetry(st grpc.BidiStreamingServer[autonomav1.ReceptorTelemetryBatch, autonomav1.NucleusDirective]) error {
	n.mu.Lock()
	n.streams++
	d := n.directive
	n.mu.Unlock()
	if d != nil {
		if err := st.Send(d); err != nil {
			return err
		}
	}
	for {
		b, err := st.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n.mu.Lock()
		n.got = append(n.got, b)
		n.mu.Unlock()
	}
}

func (n *fakeNucleus) received() []uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	seqs := make([]uint64, len(n.got))
	for i, b := range n.got {
		seqs[i] = b.GetSequenceNo()
	}
	return seqs
}

func (n *fakeNucleus) failedDialCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.failedDials
}

func (n *fakeNucleus) streamCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.streams
}

const bufTarget = "passthrough:///bufnet"

func testClient(n *fakeNucleus, q *Queue, onDirective func(*autonomav1.NucleusDirective)) *Client {
	return NewClient(bufTarget, q, onDirective,
		WithDialOptions(grpc.WithContextDialer(n.dial)),
		WithBackoff(5*time.Millisecond, 40*time.Millisecond),
	)
}

func runClient(t *testing.T, c *Client) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	var once sync.Once
	var result error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case result = <-done:
			case <-time.After(5 * time.Second):
				t.Error("Run did not return after its context ended")
			}
		})
		return result
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func TestClientStreamsAndReconnects(t *testing.T) {
	nucleus := newFakeNucleus(t, &autonomav1.NucleusDirective{FlushIntervalMs: 250, ExcludeNamespaces: []string{"kube-system"}})
	q := NewQueue(64)
	directives := make(chan *autonomav1.NucleusDirective, 4)
	c := testClient(nucleus, q, func(d *autonomav1.NucleusDirective) { directives <- d })
	stop := runClient(t, c)

	for i := uint64(1); i <= 3; i++ {
		q.Push(seqBatch(i))
	}
	eventually(t, 5*time.Second, "3 batches at the server", func() bool { return len(nucleus.received()) == 3 })
	if got, want := nucleus.received(), []uint64{1, 2, 3}; !equalSeqs(got, want) {
		t.Errorf("server received %v, want %v", got, want)
	}
	select {
	case d := <-directives:
		if d.GetFlushIntervalMs() != 250 || len(d.GetExcludeNamespaces()) != 1 || d.GetExcludeNamespaces()[0] != "kube-system" {
			t.Errorf("directive = %v, want flush_interval_ms 250 and the namespace exclusion", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("onDirective was not called")
	}

	// nucleusd goes away. Once the client is retrying, nothing is in flight,
	// so the queue alone decides what survives the outage.
	nucleus.stop()
	eventually(t, 5*time.Second, "a refused reconnect", func() bool { return nucleus.failedDialCount() > 0 })
	for i := uint64(4); i <= 103; i++ {
		q.Push(seqBatch(i))
	}
	if got := q.Dropped(); got != 36 {
		t.Errorf("Dropped = %d after 100 pushes into 64 slots, want 36", got)
	}

	nucleus.start()
	eventually(t, 5*time.Second, "the 64 newest batches at the restarted server", func() bool { return len(nucleus.received()) == 67 })
	want := []uint64{1, 2, 3}
	for i := uint64(40); i <= 103; i++ {
		want = append(want, i)
	}
	if got := nucleus.received(); !equalSeqs(got, want) {
		t.Errorf("server received %v, want 1..3 then 40..103", got)
	}
	if got := q.Dropped(); got != 36 {
		t.Errorf("Dropped = %d after the resume, want 36", got)
	}
	if got := nucleus.streamCount(); got != 2 {
		t.Errorf("server saw %d streams, want 2 (one per connection)", got)
	}
	select {
	case d := <-directives:
		if d.GetFlushIntervalMs() != 250 {
			t.Errorf("directive after reconnect = %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Error("no directive after the reconnect")
	}

	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("Run returned %v, want context.Canceled", err)
	}
}

func TestClientRunStopsWhileServerIsDown(t *testing.T) {
	nucleus := newFakeNucleus(t, nil)
	nucleus.stop()
	c := testClient(nucleus, NewQueue(4), nil)
	stop := runClient(t, c)
	eventually(t, 5*time.Second, "reconnect attempts", func() bool { return nucleus.failedDialCount() >= 2 })
	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("Run returned %v, want context.Canceled", err)
	}
}

func TestClientDefaultsMatchTheContract(t *testing.T) {
	c := NewClient("x", NewQueue(1), nil)
	if c.initialBackoff != 500*time.Millisecond || c.maxBackoff != 30*time.Second {
		t.Errorf("backoff = %v..%v, want 500ms..30s", c.initialBackoff, c.maxBackoff)
	}
}

// fakeSender is a stream whose Send runs a script.
type fakeSender struct {
	sends []uint64
	fn    func(call int, b *autonomav1.ReceptorTelemetryBatch) error
}

func (f *fakeSender) Send(b *autonomav1.ReceptorTelemetryBatch) error {
	f.sends = append(f.sends, b.GetSequenceNo())
	if f.fn == nil {
		return nil
	}
	return f.fn(len(f.sends), b)
}

func TestSendLoopPushesBackAnUndeliveredBatch(t *testing.T) {
	q := NewQueue(8)
	for i := uint64(1); i <= 3; i++ {
		q.Push(seqBatch(i))
	}
	boom := errors.New("transport is closing")
	s := &fakeSender{fn: func(call int, _ *autonomav1.ReceptorTelemetryBatch) error {
		if call == 2 {
			return boom
		}
		return nil
	}}
	c := NewClient("x", q, nil)

	sent, err := c.sendLoop(context.Background(), s)
	if !errors.Is(err, boom) {
		t.Fatalf("sendLoop error = %v, want %v", err, boom)
	}
	if sent != 1 {
		t.Errorf("sent = %d, want 1 acknowledged batch", sent)
	}
	if got, want := popSeqs(t, q), []uint64{2, 3}; !equalSeqs(got, want) {
		t.Errorf("queue holds %v, want the failed batch back at the head: %v", got, want)
	}
	if q.Dropped() != 0 {
		t.Errorf("Dropped = %d, want 0", q.Dropped())
	}
}

func TestSendLoopPushBackIntoFullQueueDropsTheOldest(t *testing.T) {
	q := NewQueue(2)
	q.Push(seqBatch(1))
	q.Push(seqBatch(2))
	// While batch 1 is being sent, a producer refills the queue.
	s := &fakeSender{fn: func(_ int, _ *autonomav1.ReceptorTelemetryBatch) error {
		q.Push(seqBatch(3))
		return errors.New("stream failed")
	}}
	c := NewClient("x", q, nil)

	if _, err := c.sendLoop(context.Background(), s); err == nil {
		t.Fatal("sendLoop returned nil after a failed Send")
	}
	if got, want := popSeqs(t, q), []uint64{2, 3}; !equalSeqs(got, want) {
		t.Errorf("queue holds %v, want %v (batch 1, the oldest, dropped)", got, want)
	}
	if got := q.Dropped(); got != 1 {
		t.Errorf("Dropped = %d, want 1", got)
	}
}

func TestSendLoopStopsWithoutTakingBatchesOnceCanceled(t *testing.T) {
	q := NewQueue(2)
	q.Push(seqBatch(1))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &fakeSender{}
	sent, err := NewClient("x", q, nil).sendLoop(ctx, s)
	if !errors.Is(err, context.Canceled) || sent != 0 || len(s.sends) != 0 {
		t.Errorf("sendLoop = %d, %v, sends %v; want 0, context.Canceled, none", sent, err, s.sends)
	}
	if q.Len() != 1 {
		t.Errorf("Len = %d, want the batch left in the queue", q.Len())
	}
}

func TestRunBackoffDoublesToTheCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := NewClient("x", NewQueue(1), nil)
	var waits []time.Duration
	c.session = func(context.Context) (bool, error) { return false, errors.New("refused") }
	c.wait = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		if len(waits) == 9 {
			cancel()
		}
		return ctx.Err()
	}
	if err := c.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	want := []time.Duration{
		500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second,
	}
	if len(waits) != len(want) {
		t.Fatalf("waits = %v, want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("wait %d = %v, want %v", i, waits[i], want[i])
		}
	}
}

func TestRunBackoffResetsAfterAStreamMadeProgress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := NewClient("x", NewQueue(1), nil)
	script := []bool{false, false, true, false, false}
	call := 0
	var waits []time.Duration
	c.session = func(context.Context) (bool, error) {
		p := script[call]
		call++
		return p, errors.New("stream failed")
	}
	c.wait = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		if call == len(script) {
			cancel()
		}
		return ctx.Err()
	}
	if err := c.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	want := []time.Duration{500 * time.Millisecond, time.Second, 500 * time.Millisecond, time.Second, 2 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits = %v, want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("wait %d = %v, want %v (a stream that delivered something resets the backoff)", i, waits[i], want[i])
		}
	}
}

func TestRunDoesNotWaitOnceCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := NewClient("x", NewQueue(1), nil)
	c.session = func(ctx context.Context) (bool, error) {
		cancel()
		return false, ctx.Err()
	}
	c.wait = func(context.Context, time.Duration) error {
		t.Error("Run waited after its context ended")
		return nil
	}
	if err := c.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
}
