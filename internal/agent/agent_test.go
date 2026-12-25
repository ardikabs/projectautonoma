package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"k8s.io/client-go/kubernetes/fake"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/certrot"
	"github.com/ardikabs/projectautonoma/internal/harvest"
	"github.com/ardikabs/projectautonoma/internal/nucleus"
	"github.com/ardikabs/projectautonoma/internal/tlsconf"
	"github.com/ardikabs/projectautonoma/internal/tlsconf/tlstest"
	"github.com/ardikabs/projectautonoma/internal/transport"
)

func TestClampInterval(t *testing.T) {
	for _, tc := range []struct {
		in, want time.Duration
	}{
		{0, DefaultFlushInterval},
		{-time.Second, MinFlushInterval},
		{time.Millisecond, MinFlushInterval},
		{100 * time.Millisecond, 100 * time.Millisecond},
		{750 * time.Millisecond, 750 * time.Millisecond},
		{10 * time.Second, 10 * time.Second},
		{time.Minute, MaxFlushInterval},
	} {
		if got := clampInterval(tc.in); got != tc.want {
			t.Errorf("clampInterval(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestSettingsApplyDirective(t *testing.T) {
	s := newSettings(500*time.Millisecond, slog.New(slog.DiscardHandler))

	s.apply(&autonomav1.NucleusDirective{FlushIntervalMs: 2000, ExcludeNamespaces: []string{"kube-system"}})
	if got := s.interval(); got != 2*time.Second {
		t.Errorf("interval after 2000 ms = %v", got)
	}
	if got := s.excluded(); !slices.Equal(got, []string{"kube-system"}) {
		t.Errorf("excluded = %v", got)
	}

	s.apply(&autonomav1.NucleusDirective{FlushIntervalMs: 5})
	if got := s.interval(); got != MinFlushInterval {
		t.Errorf("interval after 5 ms = %v, want %v", got, MinFlushInterval)
	}
	// A settings directive replaces the namespace list, even with none.
	if got := s.excluded(); len(got) != 0 {
		t.Errorf("excluded after a settings directive with no list = %v, want it cleared", got)
	}
	s.apply(&autonomav1.NucleusDirective{FlushIntervalMs: 60000})
	if got := s.interval(); got != MaxFlushInterval {
		t.Errorf("interval after 60000 ms = %v, want %v", got, MaxFlushInterval)
	}
}

// A directive with flush_interval_ms 0 only acknowledges batches: it changes
// neither the interval nor the namespace list, whatever else it carries, and
// logs a warning if filter lists were attached.
func TestSettingsAckOnlyDirectiveChangesNothing(t *testing.T) {
	logs := &logSink{}
	s := newSettings(500*time.Millisecond, logs.logger())
	s.apply(&autonomav1.NucleusDirective{FlushIntervalMs: 2000, ExcludeNamespaces: []string{"kube-system"}})

	// Pure ack logs no warning.
	s.apply(&autonomav1.NucleusDirective{AckSequenceNo: 7})
	if warns := logs.lines("level=WARN"); len(warns) != 0 {
		t.Fatalf("pure ack logged warnings: %v", warns)
	}

	for _, d := range []*autonomav1.NucleusDirective{
		{AckSequenceNo: 8, ExcludeNamespaces: []string{"other"}},
		{AckSequenceNo: 9, IncludeNamespaces: []string{"prod"}},
		{AckSequenceNo: 10, IncludeCgroupPrefixes: []string{"/kubepods"}},
		{AckSequenceNo: 11, ExcludeCgroupPrefixes: []string{"/kubepods/besteffort"}},
	} {
		s.apply(d)
		if got := s.interval(); got != 2*time.Second {
			t.Errorf("after %v: interval = %v, want 2s kept", d, got)
		}
		if got := s.excluded(); !slices.Equal(got, []string{"kube-system"}) {
			t.Errorf("after %v: excluded = %v, want [kube-system] kept", d, got)
		}
	}
	warns := logs.lines("flush_interval_ms")
	if len(warns) != 4 {
		t.Fatalf("got %d warnings for flush_interval_ms=0 with filters, want 4:\n%s", len(warns), logs.String())
	}
	for _, w := range warns {
		if !strings.Contains(w, "level=WARN") {
			t.Errorf("expected level=WARN log line, got: %s", w)
		}
	}
}

// All four FR-4.2 filter lists are stored by a settings directive, cloned away
// from the caller, and left untouched by ack-only directives.
func TestSettingsStoresAllFR42Filters(t *testing.T) {
	s := newSettings(500*time.Millisecond, slog.New(slog.DiscardHandler))

	s.apply(&autonomav1.NucleusDirective{
		FlushIntervalMs:       1000,
		IncludeNamespaces:     []string{"prod", "payments"},
		ExcludeNamespaces:     []string{"kube-system"},
		IncludeCgroupPrefixes: []string{"/kubepods"},
		ExcludeCgroupPrefixes: []string{"/kubepods/besteffort"},
	})
	got := s.filter()
	if !slices.Equal(got.IncludeNamespaces, []string{"prod", "payments"}) ||
		!slices.Equal(got.ExcludeNamespaces, []string{"kube-system"}) ||
		!slices.Equal(got.IncludeCgroupPrefixes, []string{"/kubepods"}) ||
		!slices.Equal(got.ExcludeCgroupPrefixes, []string{"/kubepods/besteffort"}) {
		t.Fatalf("filter = %+v", got)
	}
	if s.interval() != time.Second {
		t.Errorf("interval = %v, want 1s", s.interval())
	}

	// Ack-only directives do not clobber stored filters.
	s.apply(&autonomav1.NucleusDirective{AckSequenceNo: 42})
	if again := s.filter(); !slices.Equal(again.IncludeNamespaces, []string{"prod", "payments"}) {
		t.Errorf("after ack-only directive: filter = %+v", again)
	}
}

func TestSettingsExcludedIsACopy(t *testing.T) {
	s := newSettings(time.Second, slog.New(slog.DiscardHandler))
	in := []string{"a"}
	s.apply(&autonomav1.NucleusDirective{FlushIntervalMs: 1000, ExcludeNamespaces: in})
	in[0] = "changed"
	got := s.excluded()
	got[0] = "also changed"
	if again := s.excluded(); !slices.Equal(again, []string{"a"}) {
		t.Errorf("excluded = %v, want [a]", again)
	}
}

func TestSelfHealth(t *testing.T) {
	flows := []harvest.Flow{
		{Key: abi.FlowKey{CgroupID: 7, RemotePort: 1}},
		{Key: abi.FlowKey{CgroupID: 7, RemotePort: 2}},
		{Key: abi.FlowKey{CgroupID: 9}},
	}
	events := []abi.PrecursorEvent{{CgroupID: 9}, {CgroupID: 11}}
	counters := abi.ReceptorCounters{RingbufDropped: 3, SkbEventsFiltered: 4, SockCtxMisses: 5, PrecursorRatelimited: 6}
	features := []autonomav1.Feature{autonomav1.Feature_FEATURE_PSI}

	got := selfHealth(flows, events, counters, healthSources{
		readerDropped: 2,
		queueDropped:  8,
		flowCapacity:  32768,
		features:      features,
	})
	want := &autonomav1.ReceptorSelfHealth{
		RingbufEventsDropped:       5,
		GrpcBatchesDropped:         8,
		ActiveFlowEntries:          3,
		TrackedCgroups:             3,
		SkbEventsFiltered:          4,
		SockCtxMisses:              5,
		PrecursorEventsRatelimited: 6,
		FlowMapCapacity:            32768,
		ActiveFeatures:             features,
	}
	if got.String() != want.String() {
		t.Errorf("selfHealth =\n%v\nwant\n%v", got, want)
	}
}

func TestBootTimeIsWallClockMinusUptime(t *testing.T) {
	bt := bootTimeNs()
	now := uint64(time.Now().UnixNano())
	if bt == 0 || bt >= now {
		t.Fatalf("bootTimeNs = %d, now %d", bt, now)
	}
}

func TestRunRefusesWithoutTransportSecurity(t *testing.T) {
	pki := tlstest.NewPKI(t)
	kube := fake.NewSimpleClientset()
	csr := &certrot.ClientConfig{}
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"neither TLS nor Insecure", Config{}},
		{"both TLS and Insecure", Config{Insecure: true, TLS: &pki.Client}},
		{"both TLS and TLSCSR", Config{TLS: &pki.Client, TLSCSR: csr, Kube: kube}},
		{"both Insecure and TLSCSR", Config{Insecure: true, TLSCSR: csr, Kube: kube}},
		{"TLSCSR without Kube", Config{TLSCSR: csr}},
		{"partial TLS", Config{TLS: &tlsconf.Files{CA: pki.Client.CA}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.NucleusAddr, cfg.NodeName, cfg.CgroupRoot = "127.0.0.1:1", "n", "/sys/fs/cgroup"
			err := Run(context.Background(), cfg)
			if !errors.Is(err, ErrTransportMode) {
				t.Fatalf("Run = %v, want ErrTransportMode before any sensor is loaded", err)
			}
		})
	}
}

func TestTransportModeName(t *testing.T) {
	pki := tlstest.NewPKI(t)
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"insecure", Config{Insecure: true}, "insecure"},
		{"mtls", Config{TLS: &pki.Client}, "mtls"},
		{"mtls-csr", Config{TLSCSR: &certrot.ClientConfig{}}, "mtls-csr"},
	} {
		if got := transportMode(tc.cfg); got != tc.want {
			t.Errorf("%s: transportMode = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRunFailsOnUnreadableTLSFiles(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	err := Run(context.Background(), Config{
		NucleusAddr: "127.0.0.1:1",
		TLS:         &tlsconf.Files{CA: missing, Cert: missing, Key: missing},
	})
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("Run = %v, want an error naming %s", err, missing)
	}
}

func TestDialOptionsTransportMode(t *testing.T) {
	pki := tlstest.NewPKI(t)

	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"insecure", Config{Insecure: true}},
		{"mTLS", Config{TLS: &pki.Client}},
		{"mTLS with a server name", Config{TLS: &pki.Client, ServerName: "nucleusd.example.svc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := dialOptions(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(opts) == 0 {
				t.Error("no dial options")
			}
		})
	}

	for _, tc := range []struct {
		name string
		cfg  Config
		want []string // every string must be in the error
	}{
		{"neither", Config{}, []string{"TLS", "Insecure"}},
		{"both", Config{Insecure: true, TLS: &pki.Client}, []string{"Insecure", "cannot be combined"}},
		{"insecure and TLSCSR", Config{Insecure: true, TLSCSR: &certrot.ClientConfig{}, Kube: fake.NewSimpleClientset()}, []string{"Insecure", "TLSCSR"}},
		{"TLS and TLSCSR", Config{TLS: &pki.Client, TLSCSR: &certrot.ClientConfig{}, Kube: fake.NewSimpleClientset()}, []string{"TLS", "TLSCSR"}},
		{"TLSCSR without Kube", Config{TLSCSR: &certrot.ClientConfig{}}, []string{"TLSCSR", "Kubernetes client"}},
		{"TLSCSR direct dialOptions", Config{TLSCSR: &certrot.ClientConfig{}, Kube: fake.NewSimpleClientset()}, []string{"TLSCSR", "Run"}},
		{"no CA", Config{TLS: &tlsconf.Files{Cert: pki.Client.Cert, Key: pki.Client.Key}}, []string{"incomplete", "CA"}},
		{"no cert", Config{TLS: &tlsconf.Files{CA: pki.Client.CA, Key: pki.Client.Key}}, []string{"incomplete", "Cert"}},
		{"no key", Config{TLS: &tlsconf.Files{CA: pki.Client.CA, Cert: pki.Client.Cert}}, []string{"incomplete", "Key"}},
		{"empty TLS", Config{TLS: &tlsconf.Files{}}, []string{"incomplete", "CA", "Cert", "Key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := dialOptions(tc.cfg)
			if !errors.Is(err, ErrTransportMode) {
				t.Fatalf("dialOptions = %v, want ErrTransportMode", err)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}

	t.Run("unreadable files", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		_, err := dialOptions(Config{TLS: &tlsconf.Files{CA: missing, Cert: missing, Key: missing}})
		if err == nil || !strings.Contains(err.Error(), missing) {
			t.Fatalf("dialOptions = %v, want an error naming %s", err, missing)
		}
	})
}

// logSink is a bytes.Buffer safe for the concurrent writes of loggers.
type logSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *logSink) logger() *slog.Logger { return slog.New(slog.NewTextHandler(s, nil)) }

// lines returns the log lines that contain msg.
func (s *logSink) lines(msg string) []string {
	var out []string
	for _, l := range strings.Split(s.String(), "\n") {
		if strings.Contains(l, msg) {
			out = append(out, l)
		}
	}
	return out
}

// await polls cond until it holds or the timeout passes.
func await(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// tlsIngest is a NucleusIngress on a loopback port, served with the mTLS
// credentials nucleusd uses. Every stream gets one directive first; the
// sequence numbers of the batches it receives are kept.
type tlsIngest struct {
	autonomav1.UnimplementedNucleusIngressServer

	addr string
	logs *logSink // the server's own log, where it records refused handshakes

	mu      sync.Mutex
	seqs    []uint64
	streams int
}

func startTLSIngest(t *testing.T, files tlsconf.Files) *tlsIngest {
	t.Helper()
	n := &tlsIngest{logs: &logSink{}}
	tc, err := tlsconf.ServerConfig(files)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(append(nucleus.ServerOptions(), grpc.Creds(nucleus.NewServerCredentials(tc, n.logs.logger())))...)
	autonomav1.RegisterNucleusIngressServer(srv, n)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	n.addr = lis.Addr().String()
	return n
}

func (n *tlsIngest) StreamTelemetry(s grpc.BidiStreamingServer[autonomav1.ReceptorTelemetryBatch, autonomav1.NucleusDirective]) error {
	n.mu.Lock()
	n.streams++
	n.mu.Unlock()
	if err := s.Send(&autonomav1.NucleusDirective{FlushIntervalMs: 250}); err != nil {
		return err
	}
	for {
		b, err := s.Recv()
		if err != nil {
			return err
		}
		n.mu.Lock()
		n.seqs = append(n.seqs, b.GetSequenceNo())
		n.mu.Unlock()
	}
}

func (n *tlsIngest) received() []uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.seqs)
}

func (n *tlsIngest) streamCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.streams
}

// TestDialOptionsMTLS drives the transport client with exactly the dial
// options Run uses against a server that requires and verifies client
// certificates. A client that cannot trust the server, or that the server
// cannot trust, delivers nothing, keeps retrying, and says why at Warn.
func TestDialOptionsMTLS(t *testing.T) {
	if DefaultServerName != tlstest.ServerDNS {
		t.Fatalf("DefaultServerName = %q, want the name of the test server certificate %q", DefaultServerName, tlstest.ServerDNS)
	}
	pki := tlstest.NewPKI(t)
	otherCA := tlstest.NewCA(t, "untrusted-ca")
	cc, ck := pki.CA.IssueClient(t, tlstest.ClientSerial, tlstest.ClientDNS)
	distrustsServer := tlstest.WriteFiles(t, otherCA.PEM, cc, ck) // a valid client certificate, but the wrong trust anchor

	t.Run("good", func(t *testing.T) {
		n := startTLSIngest(t, pki.Server)
		c := startTLSClient(t, Config{TLS: &pki.Client}, n.addr)

		c.q.Push(&autonomav1.ReceptorTelemetryBatch{SequenceNo: 7})
		await(t, 5*time.Second, "the batch at the server", func() bool { return len(n.received()) == 1 })
		if got := n.received(); got[0] != 7 {
			t.Errorf("server received %v, want [7]", got)
		}
		select {
		case d := <-c.directives:
			if d.GetFlushIntervalMs() != 250 {
				t.Errorf("directive = %v, want flush_interval_ms 250", d)
			}
		case <-time.After(5 * time.Second):
			t.Error("the server's directive did not reach the client")
		}
		if down := c.logs.lines("telemetry stream down"); len(down) != 0 {
			t.Errorf("a good client logged a stream failure: %v", down)
		}
		if refused := n.logs.lines("tls handshake failed"); len(refused) != 0 {
			t.Errorf("a good client was refused: %v", refused)
		}
	})

	for _, tc := range []struct {
		name       string
		client     tlsconf.Files
		serverName string
		clientWant []string // each client Warn contains at least one of these
		serverWant string   // in the server's refusal, if it is the one to refuse
	}{
		{"wrong server name", pki.Client, "other.autonoma-system.svc", []string{"not other.autonoma-system.svc"}, ""},
		{"server certificate from an untrusted CA", distrustsServer, "", []string{"unknown authority"}, ""},
		// With TLS 1.3 the client's handshake completes before the server
		// verifies its certificate, so what the client sees is the server's
		// alert or, if the server closes first, a reset or EOF. Only the
		// server's own refusal is exact.
		{"client certificate from another CA", pki.ClientFromOtherCA(t), "",
			[]string{"unknown certificate authority", "connection reset", "EOF", "broken pipe"}, "unknown authority"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := startTLSIngest(t, pki.Server)
			c := startTLSClient(t, Config{TLS: &tc.client, ServerName: tc.serverName}, n.addr)
			c.q.Push(&autonomav1.ReceptorTelemetryBatch{SequenceNo: 1})

			// Retrying is the point: several refusals, and Run still going.
			await(t, 10*time.Second, "three failed reconnects", func() bool { return len(c.logs.lines("telemetry stream down")) >= 3 })
			select {
			case err := <-c.done:
				t.Fatalf("Run returned %v after a handshake failure, want it to keep retrying", err)
			default:
			}
			for _, l := range c.logs.lines("telemetry stream down") {
				if !strings.Contains(l, "level=WARN") || !slices.ContainsFunc(tc.clientWant, func(w string) bool { return strings.Contains(l, w) }) {
					t.Errorf("log line is not a Warn naming one of %q:\n%s", tc.clientWant, l)
				}
			}
			if tc.serverWant != "" {
				await(t, 5*time.Second, "the server's refusal", func() bool { return len(n.logs.lines("tls handshake failed")) > 0 })
				if l := n.logs.lines("tls handshake failed")[0]; !strings.Contains(l, tc.serverWant) {
					t.Errorf("server refusal does not name %q:\n%s", tc.serverWant, l)
				}
			}
			if got, streams := n.received(), n.streamCount(); len(got) != 0 || streams != 0 {
				t.Errorf("server saw %d batches on %d streams from a refused client, want none", len(got), streams)
			}
		})
	}
}

// tlsClient is a transport client dialing with dialOptions(cfg).
type tlsClient struct {
	q          *transport.Queue
	logs       *logSink
	directives chan *autonomav1.NucleusDirective
	done       chan error
}

func startTLSClient(t *testing.T, cfg Config, addr string) *tlsClient {
	t.Helper()
	opts, err := dialOptions(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &tlsClient{
		q:          transport.NewQueue(8),
		logs:       &logSink{},
		directives: make(chan *autonomav1.NucleusDirective, 4),
		done:       make(chan error, 1),
	}
	client := transport.NewClient(addr, c.q, func(d *autonomav1.NucleusDirective) { c.directives <- d },
		transport.WithDialOptions(opts...),
		transport.WithBackoff(5*time.Millisecond, 20*time.Millisecond),
		transport.WithLogger(c.logs.logger()))
	ctx, cancel := context.WithCancel(context.Background())
	go func() { c.done <- client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-c.done:
		case <-time.After(5 * time.Second):
			t.Error("the client did not stop after its context ended")
		}
	})
	return c
}
