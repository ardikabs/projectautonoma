package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// fakeClock is a clock tests advance by hand. It is safe for concurrent use:
// the loop reads it from its own goroutine.
type fakeClock struct{ elapsed atomic.Int64 }

var clockBase = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

func (c *fakeClock) now() time.Time          { return clockBase.Add(time.Duration(c.elapsed.Load())) }
func (c *fakeClock) advance(d time.Duration) { c.elapsed.Add(int64(d)) }

// probe sends one request to the health handler in process.
func probe(t *testing.T, h *probeState, method, path string) (code int, body string, hdr http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.handler().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec.Code, strings.TrimSpace(rec.Body.String()), rec.Header()
}

func wantCode(t *testing.T, h *probeState, path string, want int) {
	t.Helper()
	if code, body, _ := probe(t, h, http.MethodGet, path); code != want {
		t.Errorf("GET %s = %d %q, want %d", path, code, body, want)
	}
}

// Until the loop starts, /healthz is 200 for the startup grace so the kubelet
// does not kill a pod that is syncing its pod cache or loading BPF, then 503.
func TestHealthzStartupGrace(t *testing.T) {
	clk := &fakeClock{}
	h := newProbeState(clk.now, time.Minute, nil)

	wantCode(t, h, "/healthz", http.StatusOK)
	clk.advance(59 * time.Second)
	wantCode(t, h, "/healthz", http.StatusOK)
	clk.advance(2 * time.Second)
	wantCode(t, h, "/healthz", http.StatusServiceUnavailable)
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable)
}

// While waiting on CSR/CA bootstrap, /healthz stays 200 past startupGrace
// (and /readyz stays 503). Once bootstrap ends, the full startupGrace window
// applies to pod sync and BPF load.
func TestHealthzBootstrapResetsStartupGrace(t *testing.T) {
	clk := &fakeClock{}
	h := newProbeState(clk.now, time.Minute, nil)

	h.beginBootstrap()
	clk.advance(2 * time.Minute) // beyond startupGrace while waiting on nucleusd PVC/CA/CSR
	wantCode(t, h, "/healthz", http.StatusOK)
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable)

	h.endBootstrap()
	clk.advance(59 * time.Second)
	wantCode(t, h, "/healthz", http.StatusOK)
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable)

	clk.advance(2 * time.Second) // 61s after endBootstrap > 60s startupGrace
	wantCode(t, h, "/healthz", http.StatusServiceUnavailable)
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable)
}

func TestStartupGraceCoversPodSync(t *testing.T) {
	if startupGrace != podSyncTimeout+30*time.Second {
		t.Errorf("startupGrace = %v, want the pod sync timeout plus 30s", startupGrace)
	}
}

// Once the loop runs, /healthz is 200 iff a tick completed within
// max(3 x interval, 5s) of the interval the loop currently runs at.
func TestHealthzTickWindow(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval time.Duration
		ok       time.Duration // a stall this long is still live
		stalled  time.Duration // a stall this long is not
	}{
		{"floor", 500 * time.Millisecond, 4900 * time.Millisecond, 5100 * time.Millisecond},
		{"min interval", 100 * time.Millisecond, 4900 * time.Millisecond, 5100 * time.Millisecond},
		{"three intervals", 10 * time.Second, 29 * time.Second, 31 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := &fakeClock{}
			h := newProbeState(clk.now, time.Minute, nil)
			h.loopStarted(tc.interval)

			// The startup grace no longer applies once the loop runs.
			clk.advance(tc.ok)
			wantCode(t, h, "/healthz", http.StatusOK)
			clk.advance(tc.stalled - tc.ok)
			wantCode(t, h, "/healthz", http.StatusServiceUnavailable)

			// A tick completing brings it back.
			h.ticked(tc.interval)
			wantCode(t, h, "/healthz", http.StatusOK)
		})
	}
}

// The window follows the interval the loop currently runs at: a directive that
// lengthens it widens the window, and one that shortens it narrows it.
func TestHealthzWindowFollowsInterval(t *testing.T) {
	clk := &fakeClock{}
	h := newProbeState(clk.now, time.Minute, nil)
	h.loopStarted(500 * time.Millisecond)
	h.ticked(10 * time.Second)

	clk.advance(20 * time.Second) // a stall the 5s floor would not forgive
	wantCode(t, h, "/healthz", http.StatusOK)

	h.ticked(100 * time.Millisecond)
	clk.advance(6 * time.Second)
	wantCode(t, h, "/healthz", http.StatusServiceUnavailable)
}

func TestReadyz(t *testing.T) {
	clk := &fakeClock{}
	stop := make(chan struct{})
	h := newProbeState(clk.now, time.Minute, stop)

	wantCode(t, h, "/readyz", http.StatusServiceUnavailable) // nothing loaded
	h.bpfLoaded()
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable) // loaded, no batch yet
	h.loopStarted(time.Second)
	h.ticked(time.Second)
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable) // a tick that built nothing
	h.batchBuilt()
	wantCode(t, h, "/readyz", http.StatusOK)

	close(stop) // shutdown begins
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable)
}

// Batches alone are not enough: BPF must be loaded.
func TestReadyzNeedsBPF(t *testing.T) {
	h := newProbeState((&fakeClock{}).now, time.Minute, nil)
	h.batchBuilt()
	wantCode(t, h, "/readyz", http.StatusServiceUnavailable)
}

func TestHealthMethodsAndPaths(t *testing.T) {
	clk := &fakeClock{}
	h := newProbeState(clk.now, time.Minute, nil)
	h.bpfLoaded()
	h.batchBuilt() // both endpoints are 200: only the request can fail

	for _, path := range []string{"/healthz", "/readyz"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions} {
			code, _, hdr := probe(t, h, method, path)
			if code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s = %d, want 405", method, path, code)
			}
			if got := hdr.Get("Allow"); got != http.MethodGet {
				t.Errorf("%s %s Allow = %q, want GET", method, path, got)
			}
		}
		if code, body, _ := probe(t, h, http.MethodGet, path); code != http.StatusOK || body != "ok" {
			t.Errorf("GET %s = %d %q, want 200 ok", path, code, body)
		}
	}
	for _, path := range []string{"/", "/metrics", "/healthz/", "/readyz/x", "/livez"} {
		if code, _, _ := probe(t, h, http.MethodGet, path); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, code)
		}
	}
}

// The 503 bodies are a short fixed reason and nothing from the agent.
func TestHealthBodiesCarryNoData(t *testing.T) {
	clk := &fakeClock{}
	h := newProbeState(clk.now, time.Minute, nil)
	for _, path := range []string{"/healthz", "/readyz"} {
		clk.advance(time.Hour)
		code, body, hdr := probe(t, h, http.MethodGet, path)
		if code != http.StatusServiceUnavailable || body == "" || len(body) > 64 {
			t.Errorf("GET %s = %d %q, want 503 and a short reason", path, code, body)
		}
		if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("GET %s Content-Type = %q, want text/plain", path, ct)
		}
	}
}

// loopHarness runs a loop whose per-window work is the test's tickFn, so the
// loop's timing and its effect on health are tested without BPF.
type loopHarness struct {
	h      *probeState
	clk    *fakeClock
	set    *settings
	cancel context.CancelFunc
	done   chan struct{}
}

// startLoop starts a loop at interval. tickFn receives the 1-based tick number
// and the loop's context; its result is the number of batches built.
func startLoop(t *testing.T, interval time.Duration, tickFn func(n int, ctx context.Context) int) *loopHarness {
	t.Helper()
	clk := &fakeClock{}
	ctx, cancel := context.WithCancel(context.Background())
	lh := &loopHarness{
		h:      newProbeState(clk.now, time.Hour, ctx.Done()),
		clk:    clk,
		set:    newSettings(interval, slog.New(slog.DiscardHandler)),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	lh.h.bpfLoaded()
	n := 0
	l := &loop{
		log:    slog.New(slog.DiscardHandler),
		set:    lh.set,
		probes: lh.h,
		tickFn: func() int { n++; return tickFn(n, ctx) },
	}
	go func() { defer close(lh.done); l.run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-lh.done
	})
	return lh
}

// A loop that stops completing ticks (Build or a harvest blocking) turns
// /healthz to 503 once the window passes, and a tick completing recovers it.
func TestLoopStallTurnsHealthzRed(t *testing.T) {
	entered := make(chan int)
	release := make(chan struct{})
	lh := startLoop(t, time.Millisecond, func(n int, ctx context.Context) int {
		select {
		case entered <- n: // the test sees every tick start
		case <-ctx.Done():
			return 0
		}
		if n == 2 {
			select {
			case <-release: // the wedge
			case <-ctx.Done():
			}
		}
		return 1
	})

	// Tick 2 starting means tick 1 completed and was recorded.
	<-entered // 1
	<-entered // 2, now wedged
	wantCode(t, lh.h, "/healthz", http.StatusOK)
	lh.clk.advance(4 * time.Second)
	wantCode(t, lh.h, "/healthz", http.StatusOK)
	lh.clk.advance(2 * time.Second) // 6s since the last completed tick, window 5s
	wantCode(t, lh.h, "/healthz", http.StatusServiceUnavailable)

	close(release)
	if n := <-entered; n != 3 { // tick 2 completed
		t.Fatalf("tick %d started, want 3", n)
	}
	wantCode(t, lh.h, "/healthz", http.StatusOK)
}

// /readyz turns 200 when a tick has built a batch, not before.
func TestLoopReadyAfterFirstBatch(t *testing.T) {
	entered := make(chan int)
	release := make(chan struct{})
	lh := startLoop(t, time.Millisecond, func(n int, ctx context.Context) int {
		select {
		case entered <- n:
		case <-ctx.Done():
			return 0
		}
		switch n {
		case 1:
			return 0 // e.g. the epoch did not flip: no window closed
		case 2:
			select { // hold the batch back until the test has looked
			case <-release:
			case <-ctx.Done():
			}
		}
		return 1
	})

	<-entered // 1
	<-entered // 2: tick 1 completed with no batch, tick 2 is held
	wantCode(t, lh.h, "/readyz", http.StatusServiceUnavailable)
	close(release)
	<-entered // 3: tick 2 completed with a batch
	wantCode(t, lh.h, "/readyz", http.StatusOK)
}

// A directive that lengthens the interval widens the window as soon as the
// loop picks it up, so a slow loop is not killed for being slow on purpose.
func TestLoopWindowFollowsDirective(t *testing.T) {
	var lh *loopHarness
	ready := make(chan struct{})
	lh = startLoop(t, time.Millisecond, func(n int, ctx context.Context) int {
		<-ready
		lh.set.apply(&autonomav1.NucleusDirective{FlushIntervalMs: 10000})
		lh.cancel() // the loop stops after recording this tick
		return 1
	})
	close(ready)
	<-lh.done

	lh.clk.advance(25 * time.Second) // beyond 5s, within 3 x 10s
	wantCode(t, lh.h, "/healthz", http.StatusOK)
	lh.clk.advance(6 * time.Second)
	wantCode(t, lh.h, "/healthz", http.StatusServiceUnavailable)
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func TestServeHealth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clk := &fakeClock{}
	h := newProbeState(clk.now, time.Minute, ctx.Done())
	srv, err := serveHealth("127.0.0.1:0", h, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + srv.Addr().String()

	if code, body := get(t, base+"/healthz"); code != http.StatusOK || body != "ok" {
		t.Errorf("GET /healthz = %d %q during startup", code, body)
	}
	if code, _ := get(t, base+"/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz = %d during startup, want 503", code)
	}
	h.bpfLoaded()
	h.batchBuilt()
	if code, _ := get(t, base+"/readyz"); code != http.StatusOK {
		t.Errorf("GET /readyz = %d once ready, want 200", code)
	}

	cancel() // the agent is shutting down
	if code, _ := get(t, base+"/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz = %d after ctx cancel, want 503 at once", code)
	}

	srv.Close()
	srv.Close() // idempotent
	if _, err := http.Get(base + "/healthz"); err == nil {
		t.Error("the server still answers after Close")
	}
}

func TestServeHealthRejectsABusyAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	h := newProbeState((&fakeClock{}).now, time.Minute, nil)
	if srv, err := serveHealth(ln.Addr().String(), h, slog.New(slog.DiscardHandler)); err == nil {
		srv.Close()
		t.Fatal("serveHealth succeeded on an address in use")
	}
}

// freeAddr returns a loopback address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// Run fails before loading anything when the health address cannot be bound.
func TestRunFailsOnBusyHealthAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	err = Run(context.Background(), Config{
		NucleusAddr:  "127.0.0.1:1",
		NodeName:     "node-a",
		Insecure:     true,
		HealthListen: ln.Addr().String(),
		Logger:       slog.New(slog.DiscardHandler),
	})
	if err == nil || !strings.Contains(err.Error(), "health") {
		t.Fatalf("Run = %v, want a health listener error", err)
	}
}

// The health server is up while the pod cache is still syncing, before the
// sensors load: /healthz is 200 (startup grace) and /readyz is 503.
func TestRunServesHealthDuringPodSync(t *testing.T) {
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type codes struct{ healthz, readyz int }
	seen := make(chan codes, 1)
	var once sync.Once
	kube := fake.NewClientset()
	kube.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		// Every list fails, so the sync stays pending. The first one reports
		// what the probes see meanwhile.
		once.Do(func() {
			seen <- codes{
				healthz: statusOf(t, "http://"+addr+"/healthz"),
				readyz:  statusOf(t, "http://"+addr+"/readyz"),
			}
		})
		return true, nil, errors.New("apiserver unreachable")
	})

	runErr := make(chan error, 1)
	go func() {
		runErr <- Run(ctx, Config{
			NucleusAddr:  "127.0.0.1:1",
			NodeName:     "node-a",
			Insecure:     true,
			Kube:         kube,
			HealthListen: addr,
			Logger:       slog.New(slog.DiscardHandler),
		})
	}()

	select {
	case got := <-seen:
		if got.healthz != http.StatusOK || got.readyz != http.StatusServiceUnavailable {
			t.Errorf("during pod sync: /healthz %d, /readyz %d, want 200 and 503", got.healthz, got.readyz)
		}
	case err := <-runErr:
		t.Fatalf("Run returned before the pod sync started: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the pod sync never started")
	}
	cancel()
	if err := <-runErr; err != nil {
		t.Errorf("Run after cancel = %v, want nil", err)
	}
	if _, err := http.Get("http://" + addr + "/healthz"); err == nil {
		t.Error("the health server still answers after Run returned")
	}
}

func statusOf(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Errorf("GET %s: %v", url, err)
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}
