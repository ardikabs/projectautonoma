package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// Reconnect backoff bounds (plan "Defaults"): a failed attempt waits
// DefaultInitialBackoff, and each further failure doubles the wait up to
// DefaultMaxBackoff.
const (
	DefaultInitialBackoff = 500 * time.Millisecond
	DefaultMaxBackoff     = 30 * time.Second
)

// Client keeps one NucleusIngress.StreamTelemetry stream open: it sends the
// queue's batches, delivers the directives nucleusd answers with, and
// reconnects with backoff when the stream fails.
type Client struct {
	target      string
	q           *Queue
	onDirective func(*autonomav1.NucleusDirective)

	dialOpts       []grpc.DialOption
	initialBackoff time.Duration
	maxBackoff     time.Duration
	log            *slog.Logger

	// session runs one connection until it fails or ctx ends; progressed says
	// whether it delivered or received anything. wait sleeps between sessions.
	// Both are fields so tests can script the reconnect loop.
	session func(ctx context.Context) (progressed bool, err error)
	wait    func(ctx context.Context, d time.Duration) error
}

// Option configures a Client.
type Option func(*Client)

// WithDialOptions adds gRPC dial options after the defaults, so an option that
// repeats a default replaces it. The default credentials are plaintext: pass
// grpc.WithTransportCredentials here for TLS, as the agent does for mTLS. Tests
// also use it to dial an in-memory listener.
func WithDialOptions(opts ...grpc.DialOption) Option {
	return func(c *Client) { c.dialOpts = append(c.dialOpts, opts...) }
}

// WithBackoff sets the first reconnect wait and the cap it doubles up to.
func WithBackoff(initial, maxWait time.Duration) Option {
	return func(c *Client) { c.initialBackoff, c.maxBackoff = initial, maxWait }
}

// WithLogger sets the logger for connection failures (default slog.Default).
func WithLogger(l *slog.Logger) Option {
	return func(c *Client) { c.log = l }
}

// NewClient returns a Client that streams q to target.
//
// The connection is plaintext unless the caller supplies transport
// credentials with WithDialOptions. The agent always does: mTLS, or an
// explicit --insecure.
//
// onDirective, which may be nil, is called with every directive from the
// goroutine that reads the stream. It must not block: a slow callback stalls
// the reads of the stream, and with them the detection of a closed stream.
// ack_sequence_no is not used; a batch counts as delivered once Send accepts
// it, and nothing is resent until acknowledged.
func NewClient(target string, q *Queue, onDirective func(*autonomav1.NucleusDirective), opts ...Option) *Client {
	c := &Client{
		target:         target,
		q:              q,
		onDirective:    onDirective,
		dialOpts:       []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())},
		initialBackoff: DefaultInitialBackoff,
		maxBackoff:     DefaultMaxBackoff,
		log:            slog.Default(),
		wait:           sleep,
	}
	for _, o := range opts {
		o(c)
	}
	c.session = c.runSession
	return c
}

// Run streams until ctx ends and then returns ctx's error. Every failure is
// retried, never returned: a failed stream is reopened after a wait that
// starts at the initial backoff, doubles per consecutive failure up to the
// cap, and starts over once a stream has delivered or received something.
//
// Batches stay in the queue while no stream is up. A batch taken from the
// queue that the stream then fails to send goes back to the head of the queue.
func (c *Client) Run(ctx context.Context) error {
	backoff := c.initialBackoff
	for {
		progressed, err := c.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if progressed {
			backoff = c.initialBackoff
		}
		c.log.Warn("telemetry stream down", "target", c.target, "err", err, "retry_in", backoff)
		if err := c.wait(ctx, backoff); err != nil {
			return err
		}
		backoff = min(backoff*2, c.maxBackoff)
	}
}

// sleep waits d or until ctx ends, whichever is first, and returns ctx's
// error in the second case.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// sender and receiver are the halves of a stream the loops use.
type (
	sender interface {
		Send(*autonomav1.ReceptorTelemetryBatch) error
	}
	receiver interface {
		Recv() (*autonomav1.NucleusDirective, error)
	}
)

// runSession opens a stream on a fresh connection and runs it until it fails
// or ctx ends. A connection per session keeps the retry timing in Run's
// hands instead of gRPC's own channel backoff.
func (c *Client) runSession(ctx context.Context) (progressed bool, err error) {
	conn, err := grpc.NewClient(c.target, c.dialOpts...)
	if err != nil {
		return false, fmt.Errorf("create client for %s: %w", c.target, err)
	}
	defer conn.Close()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := autonomav1.NewNucleusIngressClient(conn).StreamTelemetry(sctx)
	if err != nil {
		return false, fmt.Errorf("open stream: %w", err)
	}

	var gotDirective atomic.Bool
	recvDone := make(chan error, 1)
	go func() {
		err := c.recvLoop(stream, &gotDirective)
		cancel() // wakes the send loop even when nucleusd closed the stream cleanly
		recvDone <- err
	}()

	sent, sendErr := c.sendLoop(sctx, stream)
	cancel()
	recvErr := <-recvDone

	// A failed Send reports only io.EOF; the stream's status comes from Recv.
	// A cancellation is our own wake-up, not the cause.
	err = recvErr
	if err == nil || status.Code(err) == codes.Canceled || errors.Is(err, context.Canceled) {
		err = sendErr
	}
	return sent > 0 || gotDirective.Load(), err
}

// sendLoop sends queued batches until the stream or ctx fails. A batch that
// was popped but not accepted by Send goes back to the head of the queue.
// sent counts the batches Send accepted.
func (c *Client) sendLoop(ctx context.Context, s sender) (sent int, err error) {
	for {
		b, err := c.q.Pop(ctx)
		if err != nil {
			return sent, err
		}
		if err := s.Send(b); err != nil {
			c.q.PushFront(b)
			return sent, err
		}
		sent++
	}
}

// recvLoop hands directives to onDirective until the stream ends.
func (c *Client) recvLoop(r receiver, got *atomic.Bool) error {
	for {
		d, err := r.Recv()
		if err != nil {
			return err
		}
		got.Store(true)
		if c.onDirective != nil {
			c.onDirective(d)
		}
	}
}
