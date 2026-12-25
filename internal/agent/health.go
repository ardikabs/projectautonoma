package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

const (
	// livenessIntervals and livenessFloor set the liveness window: /healthz
	// is 200 iff the harvest loop completed a tick within
	// max(livenessIntervals x flush interval, livenessFloor).
	livenessIntervals = 3
	livenessFloor     = 5 * time.Second

	// startupGrace bounds how long /healthz stays 200 before the loop starts:
	// the pod-cache sync (up to podSyncTimeout), then the BPF load, with 30 s
	// to spare. A startup that outlasts it is stuck, and the kubelet should
	// restart the pod.
	startupGrace = podSyncTimeout + 30*time.Second

	// healthHeaderTimeout bounds reading a request's headers.
	healthHeaderTimeout = 5 * time.Second
	// healthIdleTimeout closes a keep-alive connection that sends nothing.
	healthIdleTimeout = 30 * time.Second
	// healthShutdownTimeout bounds how long Close waits for in-flight probes.
	healthShutdownTimeout = 2 * time.Second
)

// probeState is what /healthz and /readyz answer from. The agent records into
// it with atomics and the HTTP handlers only read, so a wedged harvest loop
// cannot block a probe.
//
// Liveness has three phases:
//  1. During CSR/CA bootstrap (beginBootstrap..endBootstrap), /healthz stays
//     200 while /readyz stays 503.
//  2. After bootstrap (or from creation when no bootstrap runs) until the loop
//     starts, it is the startup grace measured from graceStart.
//  3. After the loop starts it is the tick rule, so a loop that blocks (in
//     Build, or a harvest) turns /healthz to 503 once its window passes.
type probeState struct {
	now     func() time.Time
	epoch   time.Time     // creation time; the offsets below are relative to it
	grace   time.Duration // startup grace
	stopped <-chan struct{}

	bootstrapping atomic.Bool  // waiting on CSR/CA bootstrap before startup grace begins
	graceStart    atomic.Int64 // offset from epoch where the startup grace starts
	looping       atomic.Bool  // the loop has started
	lastTick      atomic.Int64 // offset of the last completed tick (or loop start)
	interval      atomic.Int64 // flush interval the loop currently runs at
	loaded        atomic.Bool  // BPF is loaded
	batched       atomic.Bool  // a batch has been built
}

// newProbeState returns the state of an agent that has just started. now is
// the clock and grace the startup grace; both are injectable for tests.
// stopped (nil for none) is closed when the agent begins shutting down, which
// takes /readyz to 503 at once.
func newProbeState(now func() time.Time, grace time.Duration, stopped <-chan struct{}) *probeState {
	return &probeState{now: now, epoch: now(), grace: grace, stopped: stopped}
}

// beginBootstrap pauses the startup grace countdown while the agent waits for
// CA discovery and CSR certificate issuance. /healthz stays 200 and /readyz
// stays 503 until endBootstrap is called.
func (p *probeState) beginBootstrap() { p.bootstrapping.Store(true) }

// endBootstrap resumes the startup grace countdown from now so pod sync and
// BPF load receive the full grace duration.
func (p *probeState) endBootstrap() {
	// graceStart goes first so a probe observing bootstrapping==false always
	// sees the reset grace window.
	p.graceStart.Store(int64(p.now().Sub(p.epoch)))
	p.bootstrapping.Store(false)
}

// bpfLoaded records that the sensors are loaded.
func (p *probeState) bpfLoaded() { p.loaded.Store(true) }

// batchBuilt records that a window produced at least one batch.
func (p *probeState) batchBuilt() { p.batched.Store(true) }

// loopStarted records that the harvest loop runs at interval. The start counts
// as the first tick: the first window is not due for a whole interval.
func (p *probeState) loopStarted(interval time.Duration) {
	p.ticked(interval)
	p.looping.Store(true)
}

// ticked records a completed tick. interval is the flush interval the loop
// runs at from now on, so a directive that changes it changes the window.
func (p *probeState) ticked(interval time.Duration) {
	// lastTick goes first. A probe reading between the two stores then sees the
	// new tick with the old window. Storing the interval first could pair a
	// narrower new window with the old, staler tick and answer 503 for a loop
	// that is not stalled.
	p.lastTick.Store(int64(p.now().Sub(p.epoch)))
	p.interval.Store(int64(interval))
}

// live reports whether the process should keep running, with the reason when
// not. The reason is a fixed string: a probe response carries no data.
func (p *probeState) live() (bool, string) {
	elapsed := p.now().Sub(p.epoch)
	if !p.looping.Load() {
		if p.bootstrapping.Load() {
			return true, "ok"
		}
		if elapsed-time.Duration(p.graceStart.Load()) < p.grace {
			return true, "ok"
		}
		return false, "startup did not finish"
	}
	window := max(livenessIntervals*time.Duration(p.interval.Load()), livenessFloor)
	if elapsed-time.Duration(p.lastTick.Load()) > window {
		return false, "harvest loop stalled"
	}
	return true, "ok"
}

// ready reports whether the agent is collecting: the sensors are loaded and a
// batch has been built. It is false once shutdown begins.
func (p *probeState) ready() (bool, string) {
	select {
	case <-p.stopped: // a nil channel never fires
		return false, "stopping"
	default:
	}
	if !p.loaded.Load() || !p.batched.Load() {
		return false, "starting"
	}
	return true, "ok"
}

// handler serves /healthz and /readyz. Both are GET only; anything else on
// them is 405 and every other path is 404.
func (p *probeState) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", checkHandler(p.live))
	mux.HandleFunc("/readyz", checkHandler(p.ready))
	return mux
}

func checkHandler(check func() (bool, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		ok, reason := check()
		if !ok {
			http.Error(w, reason, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, reason)
	}
}

// healthServer is the plain-HTTP server of the probe endpoints.
type healthServer struct {
	ln   net.Listener
	srv  *http.Server
	done chan struct{} // closed when Serve returns
}

// serveHealth listens on addr and serves p until Close. It returns once the
// socket is bound, so a bind error is the caller's to handle.
func serveHealth(addr string, p *probeState, log *slog.Logger) (*healthServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen for health probes: %w", err)
	}
	s := &healthServer{
		ln: ln,
		srv: &http.Server{
			Handler:           p.handler(),
			ReadHeaderTimeout: healthHeaderTimeout,
			IdleTimeout:       healthIdleTimeout,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		},
		done: make(chan struct{}),
	}
	go func() {
		defer close(s.done)
		if err := s.srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			log.Error("health server stopped", "err", err)
		}
	}()
	return s, nil
}

// Addr is the address the server listens on.
func (s *healthServer) Addr() net.Addr { return s.ln.Addr() }

// Close stops the server, giving in-flight requests healthShutdownTimeout.
func (s *healthServer) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), healthShutdownTimeout)
	defer cancel()
	if err := s.srv.Shutdown(ctx); err != nil {
		_ = s.srv.Close()
	}
	<-s.done
}
