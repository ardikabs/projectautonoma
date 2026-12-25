package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	certificatesv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8testing "k8s.io/client-go/testing"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/certrot"
	"github.com/ardikabs/projectautonoma/internal/tlsconf"
	"github.com/ardikabs/projectautonoma/internal/tlsconf/tlstest"
)

func TestParseFlagsDefaults(t *testing.T) {
	o, err := parseFlags([]string{"--insecure"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.grpcListen != ":7443" || o.httpListen != ":8080" || o.flushInterval != 500*time.Millisecond ||
		o.dataDir != "" || o.workloadTTL != 10*time.Minute || o.persistInterval != time.Second ||
		!o.insecure || o.tlsAuto || o.tls != (tlsconf.Files{}) ||
		o.tlsServerHosts != strings.Join(certrot.DefaultServerHosts, ",") ||
		o.tlsSignerName != certrot.DefaultSignerName ||
		o.tlsAllowedUsername != certrot.DefaultAllowedUsername ||
		o.tlsNamespace != certrot.DefaultNamespace ||
		o.tlsCASecret != certrot.DefaultCASecretName ||
		o.tlsLeafTTL != certrot.DefaultLeafTTL {
		t.Errorf("defaults = %+v", o)
	}
}

func TestParseFlags(t *testing.T) {
	o, err := parseFlags([]string{
		"--grpc-listen=127.0.0.1:1",
		"--http-listen=127.0.0.1:2",
		"--flush-interval=2s",
		"--data-dir=/var/lib/nucleusd",
		"--workload-ttl=30m",
		"--persist-interval=5s",
		"--insecure",
	}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.grpcListen != "127.0.0.1:1" || o.httpListen != "127.0.0.1:2" || o.flushInterval != 2*time.Second ||
		o.dataDir != "/var/lib/nucleusd" || o.workloadTTL != 30*time.Minute || o.persistInterval != 5*time.Second {
		t.Errorf("options = %+v", o)
	}
}

func TestParseFlagsRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"interval too short", []string{"--insecure", "--flush-interval=99ms"}, "--flush-interval"},
		{"interval too long", []string{"--insecure", "--flush-interval=11s"}, "--flush-interval"},
		{"interval zero", []string{"--insecure", "--flush-interval=0"}, "--flush-interval"},
		{"workload ttl zero", []string{"--insecure", "--workload-ttl=0"}, "--workload-ttl"},
		{"workload ttl negative", []string{"--insecure", "--workload-ttl=-1m"}, "--workload-ttl"},
		{"persist interval zero", []string{"--insecure", "--persist-interval=0"}, "--persist-interval"},
		{"persist interval negative", []string{"--insecure", "--persist-interval=-1s"}, "--persist-interval"},
		{"positional", []string{"--insecure", "extra"}, `unexpected argument "extra"`},
		{"unknown flag", []string{"--nope"}, "flag provided but not defined"},
	} {
		_, err := parseFlags(tc.args, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", tc.name, err, tc.want)
		}
	}
	if _, err := parseFlags([]string{"-h"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: err = %v, want flag.ErrHelp", err)
	}
}

func TestFlushDirective(t *testing.T) {
	d := flushDirective(1500 * time.Millisecond)()
	if d.GetFlushIntervalMs() != 1500 || d.GetAckSequenceNo() != 0 {
		t.Errorf("directive = %v, want flush_interval_ms 1500 only", d)
	}
}

// A receptord stream never ends by itself, so GracefulStop would wait for it
// forever. stopGRPC must cut it after the grace.
func TestStopGRPCCutsStreamsAfterGrace(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	autonomav1.RegisterNucleusIngressServer(srv, holdOpen{})
	go func() { _ = srv.Serve(lis) }()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stream, err := autonomav1.NewNucleusIngressClient(conn).StreamTelemetry(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil { // the handler is running
		t.Fatal(err)
	}

	const grace = 100 * time.Millisecond
	start := time.Now()
	done := make(chan struct{})
	go func() { stopGRPC(srv, grace); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("stopGRPC did not return with a stream still open")
	}
	if took := time.Since(start); took < grace {
		t.Errorf("stopGRPC returned after %v, before the %v grace: it did not try a graceful stop first", took, grace)
	}
	if _, err := stream.Recv(); err == nil {
		t.Error("the stream is still open after stopGRPC")
	}
}

func TestStopGRPCIdleReturnsAtOnce(t *testing.T) {
	srv := grpc.NewServer()
	go func() { _ = srv.Serve(bufconn.Listen(1 << 10)) }()
	start := time.Now()
	stopGRPC(srv, time.Minute)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("stopGRPC took %v with nothing open", took)
	}
}

// holdOpen answers a stream with one directive and keeps it open until the
// server cuts it.
type holdOpen struct {
	autonomav1.UnimplementedNucleusIngressServer
}

func (holdOpen) StreamTelemetry(st autonomav1.NucleusIngress_StreamTelemetryServer) error {
	if err := st.Send(&autonomav1.NucleusDirective{}); err != nil {
		return err
	}
	<-st.Context().Done()
	return nil
}

func TestParseFlagsTransportMode(t *testing.T) {
	tlsFlags := []string{"--tls-ca=/tls/ca.crt", "--tls-cert=/tls/tls.crt", "--tls-key=/tls/tls.key"}

	t.Run("complete TLS", func(t *testing.T) {
		o, err := parseFlags(tlsFlags, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		want := tlsconf.Files{CA: "/tls/ca.crt", Cert: "/tls/tls.crt", Key: "/tls/tls.key"}
		if o.insecure || o.tls != want {
			t.Errorf("options = %+v, want TLS files %+v and insecure=false", o, want)
		}
	})
	t.Run("insecure", func(t *testing.T) {
		o, err := parseFlags([]string{"--insecure"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if !o.insecure || o.tlsAuto || o.tls != (tlsconf.Files{}) {
			t.Errorf("options = %+v, want insecure=true and no TLS files", o)
		}
	})
	t.Run("tls-auto with data-dir", func(t *testing.T) {
		o, err := parseFlags([]string{"--tls-auto", "--data-dir=/var/lib/nucleusd"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if !o.tlsAuto || o.insecure || o.dataDir != "/var/lib/nucleusd" {
			t.Errorf("options = %+v, want tlsAuto=true, insecure=false, dataDir=/var/lib/nucleusd", o)
		}
	})
	t.Run("tls-auto overrides", func(t *testing.T) {
		o, err := parseFlags([]string{
			"--tls-auto",
			"--data-dir=/var/lib/nucleusd",
			"--tls-server-hosts=a.example, 10.0.0.1",
			"--tls-signer-name=example.dev/client",
			"--tls-allowed-username=",
			"--tls-namespace=custom-ns",
			"--tls-ca-secret=custom-ca",
			"--tls-leaf-ttl=12h",
		}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if o.tlsSignerName != "example.dev/client" || o.tlsAllowedUsername != "" ||
			o.tlsNamespace != "custom-ns" || o.tlsCASecret != "custom-ca" || o.tlsLeafTTL != 12*time.Hour {
			t.Errorf("options = %+v", o)
		}
		if got := parseServerHosts(o.tlsServerHosts); len(got) != 2 || got[0] != "a.example" || got[1] != "10.0.0.1" {
			t.Errorf("parseServerHosts = %q, want [a.example 10.0.0.1]", got)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
		want []string // every string must be in the error
	}{
		{"neither", nil, []string{"--tls-ca", "--tls-cert", "--tls-key", "--insecure"}},
		{"insecure and complete TLS", append([]string{"--insecure"}, tlsFlags...), []string{"--insecure", "cannot be combined"}},
		{"insecure and --tls-ca only", []string{"--insecure", "--tls-ca=/tls/ca.crt"}, []string{"--insecure", "cannot be combined"}},
		{"insecure=true spelled out and --tls-key only", []string{"--insecure=true", "--tls-key=/tls/tls.key"}, []string{"--insecure", "cannot be combined"}},
		{"tls-auto and insecure", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--insecure"}, []string{"--insecure", "--tls-auto"}},
		{"tls-auto and --tls-ca", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--tls-ca=/tls/ca.crt"}, []string{"--tls-auto", "cannot be combined"}},
		{"tls-auto and complete TLS", append([]string{"--tls-auto", "--data-dir=/var/lib/nucleusd"}, tlsFlags...), []string{"--tls-auto", "cannot be combined"}},
		{"tls-auto missing --data-dir", []string{"--tls-auto"}, []string{"--tls-auto", "--data-dir"}},
		{"tls-auto invalid --tls-leaf-ttl zero", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--tls-leaf-ttl=0"}, []string{"--tls-leaf-ttl"}},
		{"tls-auto invalid --tls-leaf-ttl negative", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--tls-leaf-ttl=-1h"}, []string{"--tls-leaf-ttl"}},
		{"tls-auto empty --tls-server-hosts", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--tls-server-hosts= , "}, []string{"--tls-server-hosts"}},
		{"tls-auto empty --tls-signer-name", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--tls-signer-name="}, []string{"--tls-signer-name"}},
		{"tls-auto empty --tls-namespace", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--tls-namespace="}, []string{"--tls-namespace"}},
		{"tls-auto empty --tls-ca-secret", []string{"--tls-auto", "--data-dir=/var/lib/nucleusd", "--tls-ca-secret="}, []string{"--tls-ca-secret"}},
		{"--tls-ca only", tlsFlags[:1], []string{"incomplete", "--tls-cert", "--tls-key"}},
		{"--tls-cert only", tlsFlags[1:2], []string{"incomplete", "--tls-ca", "--tls-key"}},
		{"--tls-key only", tlsFlags[2:], []string{"incomplete", "--tls-ca", "--tls-cert"}},
		{"no --tls-key", tlsFlags[:2], []string{"incomplete", "--tls-key"}},
		{"no --tls-cert", []string{tlsFlags[0], tlsFlags[2]}, []string{"incomplete", "--tls-cert"}},
		{"no --tls-ca", tlsFlags[1:], []string{"incomplete", "--tls-ca"}},
		{"empty --tls-key value", []string{tlsFlags[0], tlsFlags[1], "--tls-key="}, []string{"incomplete", "--tls-key"}},
		{"insecure=false and nothing else", []string{"--insecure=false"}, []string{"--tls-ca", "--insecure"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFlags(tc.args, io.Discard)
			if err == nil {
				t.Fatal("got nil error, want a startup error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}

// manifestArgs returns the items of the single `args:` list in a manifest,
// without a YAML parser (the module has no direct YAML dependency): the list
// items are the "- value" lines indented deeper than "args:", comments and
// blank lines skipped. It fails on a manifest with no list or with several, so
// a restructured manifest breaks this test instead of being misread.
func manifestArgs(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	indent := func(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }
	var args []string
	lists := 0
	argsIndent := -1
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "args:":
			lists++
			argsIndent = indent(line)
		case argsIndent < 0 || trimmed == "" || strings.HasPrefix(trimmed, "#"):
			// before the list, or filler inside it
		case indent(line) > argsIndent && strings.HasPrefix(trimmed, "- "):
			args = append(args, strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"'`))
		default:
			argsIndent = -1 // the list ended
		}
	}
	if lists != 1 {
		t.Fatalf("%s has %d args: lists, want exactly 1", path, lists)
	}
	return args
}

func TestManifestArgsReadsTheListOnly(t *testing.T) {
	path := t.TempDir() + "/m.yaml"
	manifest := `containers:
  - name: x
    # a comment before the list
    args:
      - --a=1
      # a comment inside it

      - "--b=2"
    ports:
      - name: grpc
`
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	got := manifestArgs(t, path)
	if len(got) != 2 || got[0] != "--a=1" || got[1] != "--b=2" {
		t.Errorf("manifestArgs = %q, want [--a=1 --b=2]", got)
	}

	// The manifest as it was before --insecure: parseFlags must refuse it,
	// which is what the real check relies on.
	without := strings.Replace(manifest, "      - \"--b=2\"\n", "", 1)
	if err := os.WriteFile(path, []byte(without), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseFlags(append(manifestArgs(t, path), "--flush-interval=500ms"), io.Discard); err == nil {
		t.Error("args with no transport mode were accepted")
	}
}

// The default manifest must keep starting nucleusd: its args have to satisfy
// the transport mode rules. Until the mTLS manifests land that means
// --insecure; once they do, this test follows them to the TLS flags.
func TestDeployManifestArgsAreAccepted(t *testing.T) {
	args := manifestArgs(t, "../../deploy/k8s/base/nucleusd.yaml")
	if len(args) == 0 {
		t.Fatal("found no container args in deploy/k8s/base/nucleusd.yaml")
	}
	o, err := parseFlags(args, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(%q) = %v: nucleusd would exit 2 in the cluster", args, err)
	}
	if o.grpcListen != ":7443" || o.httpListen != ":8080" || o.flushInterval != 500*time.Millisecond {
		t.Errorf("options = %+v, want the listen addresses and flush interval the Service and probes expect", o)
	}
	if !o.insecure && !o.tlsAuto && o.tls.CA == "" {
		t.Errorf("options = %+v: neither --insecure, --tls-auto nor TLS files", o)
	}
}

// A mode error is a flag error: exit 2, before anything is bound.
func TestRunTransportModeErrorExitsWithUsageCode(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--insecure", "--tls-ca=/x"},
		{"--tls-ca=/x"},
		{"--tls-auto"},
	} {
		if code := run(args); code != 2 {
			t.Errorf("run(%v) = %d, want 2", args, code)
		}
	}
}

// With complete flags that point at nothing, startup fails (exit 1) before
// anything is bound, and the error names the file.
func TestRunFailsOnUnreadableTLSFiles(t *testing.T) {
	missing := t.TempDir() + "/missing"
	args := []string{"--grpc-listen=127.0.0.1:0", "--http-listen=127.0.0.1:0", "--tls-ca=" + missing, "--tls-cert=" + missing, "--tls-key=" + missing}
	if code := run(args); code != 1 {
		t.Errorf("run(%v) = %d, want 1", args, code)
	}
	_, err := grpcCredentials(options{tls: tlsconf.Files{CA: missing, Cert: missing, Key: missing}}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf("grpcCredentials error = %v, want it to name %s", err, missing)
	}
}

// logBuffer collects JSON log lines. gRPC logs from its own goroutines, so it
// is locked.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) logger() *slog.Logger { return slog.New(slog.NewJSONHandler(b, nil)) }

func (b *logBuffer) records(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(b.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

// find returns the records with the message.
func (b *logBuffer) find(t *testing.T, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range b.records(t) {
		if r["msg"] == msg {
			out = append(out, r)
		}
	}
	return out
}

// waitFor polls for a record with the message: the server logs a failed
// handshake from its own goroutine, after the client has already given up.
func (b *logBuffer) waitFor(t *testing.T, msg string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if recs := b.find(t, msg); len(recs) > 0 {
			return recs[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q log record; got %v", msg, b.records(t))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// running is serve on loopback sockets.
type running struct {
	grpcAddr, httpAddr string
	logs               *logBuffer
	cancel             context.CancelFunc
	served             chan error
	once               sync.Once
}

// credsFor builds the server credentials from the logger serve will use, as
// run does, so the handshake log lands in the same buffer.
type credsFor func(*slog.Logger) credentials.TransportCredentials

func plaintext(*slog.Logger) credentials.TransportCredentials { return insecure.NewCredentials() }

// mtls is what run builds for complete TLS flags.
func mtls(t *testing.T, server tlsconf.Files) credsFor {
	return func(log *slog.Logger) credentials.TransportCredentials {
		t.Helper()
		creds, err := grpcCredentials(options{tls: server}, log)
		if err != nil {
			t.Fatal(err)
		}
		return creds
	}
}

func startServe(t *testing.T, mk credsFor) *running {
	t.Helper()
	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &running{
		grpcAddr: grpcLis.Addr().String(),
		httpAddr: httpLis.Addr().String(),
		logs:     new(logBuffer),
		served:   make(chan error, 1),
	}
	var ctx context.Context
	ctx, r.cancel = context.WithCancel(context.Background())
	log := r.logs.logger()
	creds := mk(log)
	go func() { r.served <- serve(ctx, grpcLis, httpLis, 250*time.Millisecond, creds, log) }()
	t.Cleanup(func() { _ = r.shutdown(t) })
	return r
}

// shutdown ends serve and returns its result. Close every client first: an open
// stream would hold GracefulStop for the whole grace.
func (r *running) shutdown(t *testing.T) error {
	t.Helper()
	var err error
	r.once.Do(func() {
		r.cancel()
		select {
		case err = <-r.served:
		case <-time.After(15 * time.Second):
			t.Error("serve did not return after its context ended")
		}
	})
	return err
}

func newConn(t *testing.T, addr string, creds credentials.TransportCredentials) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func clientCreds(t *testing.T, f tlsconf.Files) credentials.TransportCredentials {
	t.Helper()
	cfg, err := tlsconf.ClientConfig(f, tlstest.ServerDNS)
	if err != nil {
		t.Fatal(err)
	}
	return credentials.NewTLS(cfg)
}

// streamOneBatch opens the stream, reads the first directive, sends one batch
// and reads its ack.
func streamOneBatch(t *testing.T, conn *grpc.ClientConn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := autonomav1.NewNucleusIngressClient(conn).StreamTelemetry(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d, err := stream.Recv()
	if err != nil || d.GetFlushIntervalMs() != 250 {
		t.Fatalf("first directive = %v, %v; want flush_interval_ms 250", d, err)
	}
	err = stream.Send(&autonomav1.ReceptorTelemetryBatch{
		NodeName: "node-a", SequenceNo: 1,
		Workloads: []*autonomav1.WorkloadSnapshot{{CgroupId: 42, Namespace: "e2e", PodName: "e2e-client", ContainerName: "client"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ack, err := stream.Recv(); err != nil || ack.GetAckSequenceNo() != 1 {
		t.Fatalf("ack = %v, %v; want 1", ack, err)
	}
}

func wantWorkloadOverHTTP(t *testing.T, httpAddr string) {
	t.Helper()
	resp, err := http.Get("http://" + httpAddr + "/v1/workloads?namespace=e2e&pod=e2e-client")
	if err != nil {
		t.Fatal(err)
	}
	var ws []struct {
		Node     string `json:"node"`
		CgroupID uint64 `json:"cgroup_id"`
	}
	err = json.NewDecoder(resp.Body).Decode(&ws)
	resp.Body.Close()
	if err != nil || len(ws) != 1 || ws[0].Node != "node-a" || ws[0].CgroupID != 42 {
		t.Fatalf("/v1/workloads = %+v, %v", ws, err)
	}
}

// TestServeEndToEnd runs both servers on real loopback sockets: a batch sent
// over gRPC shows up in the HTTP API, and cancelling the context ends serve.
func TestServeEndToEnd(t *testing.T) {
	r := startServe(t, plaintext)
	conn := newConn(t, r.grpcAddr, insecure.NewCredentials())

	streamOneBatch(t, conn)
	wantWorkloadOverHTTP(t, r.httpAddr)

	conn.Close()
	if err := r.shutdown(t); err != nil {
		t.Errorf("serve returned %v after a requested shutdown", err)
	}
}

// The HTTP API stays plaintext whatever the gRPC mode; serve says so once.
func TestServeLogsThatHTTPIsPlaintext(t *testing.T) {
	for name, mk := range map[string]credsFor{
		"insecure": plaintext,
		"mtls":     mtls(t, tlstest.NewPKI(t).Server),
	} {
		t.Run(name, func(t *testing.T) {
			const msg = "HTTP API is served in plaintext: it is read-only and in-cluster"
			r := startServe(t, mk)
			rec := r.logs.waitFor(t, msg) // serve logs from its own goroutine
			if rec["level"] != "INFO" || rec["http"] != r.httpAddr {
				t.Errorf("record = %v, want INFO with http=%s", rec, r.httpAddr)
			}
			if n := len(r.logs.find(t, msg)); n != 1 {
				t.Errorf("got %d plaintext-HTTP records, want 1", n)
			}
		})
	}
}

// TestServeMTLS is the whole ingest path over TLS 1.3 with a client certificate:
// a receptord with a certificate from the CA streams a batch and gets its
// directive and ack, and the data reaches the HTTP API.
func TestServeMTLS(t *testing.T) {
	pki := tlstest.NewPKI(t)
	r := startServe(t, mtls(t, pki.Server))
	conn := newConn(t, r.grpcAddr, clientCreds(t, pki.Client))

	streamOneBatch(t, conn)
	wantWorkloadOverHTTP(t, r.httpAddr)

	if recs := r.logs.find(t, "tls handshake failed"); len(recs) != 0 {
		t.Errorf("a good client logged handshake failures: %v", recs)
	}
	conn.Close()
	if err := r.shutdown(t); err != nil {
		t.Errorf("serve returned %v after a requested shutdown", err)
	}
}

// A client that fails the handshake gets no stream and nucleusd logs the
// refusal at Info with the peer address and the reason. The client sees it as
// Unavailable: with TLS 1.3 it is the server's alert, read after the client's
// own handshake call has returned.
func TestServeRefusesClientsThatFailTheHandshake(t *testing.T) {
	pki := tlstest.NewPKI(t)

	anonymous := func(t *testing.T) credentials.TransportCredentials {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pki.CA.PEM)
		return credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: tlstest.ServerDNS, MinVersion: tls.VersionTLS13})
	}
	for _, tc := range []struct {
		name  string
		creds func(*testing.T) credentials.TransportCredentials
		want  string // in the logged reason
	}{
		{"client certificate from another CA", func(t *testing.T) credentials.TransportCredentials {
			return clientCreds(t, pki.ClientFromOtherCA(t))
		}, "unknown authority"},
		{"no client certificate", anonymous, "client didn't provide a certificate"},
		{"plaintext client", func(*testing.T) credentials.TransportCredentials { return insecure.NewCredentials() }, "does not look like a TLS handshake"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startServe(t, mtls(t, pki.Server))

			conn := newConn(t, r.grpcAddr, tc.creds(t))
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			stream, err := autonomav1.NewNucleusIngressClient(conn).StreamTelemetry(ctx)
			if err == nil {
				_, err = stream.Recv()
			}
			if got := status.Code(err); got != codes.Unavailable {
				t.Fatalf("client error = %v (code %v), want Unavailable", err, got)
			}

			rec := r.logs.waitFor(t, "tls handshake failed")
			if rec["level"] != "INFO" {
				t.Errorf("level = %v, want INFO", rec["level"])
			}
			if peer, _ := rec["peer"].(string); !regexp.MustCompile(`^127\.0\.0\.1:\d+$`).MatchString(peer) {
				t.Errorf("peer = %q, want the client's loopback address", rec["peer"])
			}
			if reason, _ := rec["err"].(string); !strings.Contains(reason, tc.want) {
				t.Errorf("err = %q, want it to contain %q", reason, tc.want)
			}
			if recs := r.logs.find(t, "receptord stream opened"); len(recs) != 0 {
				t.Errorf("the refused client reached the stream handler")
			}
		})
	}
}

func TestGRPCCredentialsInsecureWarns(t *testing.T) {
	var logs logBuffer
	creds, err := grpcCredentials(options{insecure: true}, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	if got := creds.Info().SecurityProtocol; got != "insecure" {
		t.Errorf("security protocol = %q, want insecure", got)
	}
	rec := logs.waitFor(t, "gRPC is served in plaintext without client authentication (--insecure)")
	if rec["level"] != "WARN" {
		t.Errorf("level = %v, want WARN", rec["level"])
	}
}

// A nil credentials value would make grpc serve plaintext. serve must refuse
// it, so plaintext is only ever the explicit insecure.NewCredentials().
func TestServeRefusesNilCredentials(t *testing.T) {
	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer grpcLis.Close()
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLis.Close()

	done := make(chan error, 1)
	go func() {
		done <- serve(context.Background(), grpcLis, httpLis, time.Second, nil, slog.New(slog.DiscardHandler))
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "credentials") {
			t.Errorf("serve(nil credentials) = %v, want an error naming the credentials", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve(nil credentials) is serving instead of returning an error")
	}
}

func TestServeReturnsListenerFailure(t *testing.T) {
	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpLis.Close() // Serve fails at once
	err = serve(context.Background(), grpcLis, httpLis, time.Second, insecure.NewCredentials(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "HTTP server") {
		t.Errorf("serve returned %v, want the HTTP server's failure", err)
	}
}

func TestServePersistsAcrossRestart(t *testing.T) {
	dataDir := t.TempDir()
	startWithData := func() *running {
		t.Helper()
		grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		httpLis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		r := &running{
			grpcAddr: grpcLis.Addr().String(),
			httpAddr: httpLis.Addr().String(),
			logs:     new(logBuffer),
			served:   make(chan error, 1),
		}
		var ctx context.Context
		ctx, r.cancel = context.WithCancel(context.Background())
		log := r.logs.logger()
		cfg := serveConfig{
			flushInterval:   250 * time.Millisecond,
			dataDir:         dataDir,
			workloadTTL:     10 * time.Minute,
			persistInterval: time.Hour, // relies on synchronous flush on shutdown
		}
		go func() { r.served <- serveWithConfig(ctx, grpcLis, httpLis, cfg, insecure.NewCredentials(), log) }()
		return r
	}

	r1 := startWithData()
	conn := newConn(t, r1.grpcAddr, insecure.NewCredentials())
	streamOneBatch(t, conn)
	wantWorkloadOverHTTP(t, r1.httpAddr)
	conn.Close()
	if err := r1.shutdown(t); err != nil {
		t.Fatalf("first serve shutdown: %v", err)
	}

	r2 := startWithData()
	defer r2.shutdown(t)
	r2.logs.waitFor(t, "loaded persisted state from sqlite")
	wantWorkloadOverHTTP(t, r2.httpAddr)
}

func TestServeTLSAutoEndToEnd(t *testing.T) {
	kube := fake.NewSimpleClientset()
	kube.PrependReactor("create", "certificatesigningrequests", func(action k8testing.Action) (bool, runtime.Object, error) {
		ca, ok := action.(k8testing.CreateAction)
		if !ok {
			return false, nil, nil
		}
		csr, ok := ca.GetObject().(*certificatesv1.CertificateSigningRequest)
		if !ok {
			return false, nil, nil
		}
		csr.Spec.Username = certrot.DefaultAllowedUsername
		return false, nil, nil
	})

	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &running{
		grpcAddr: grpcLis.Addr().String(),
		httpAddr: httpLis.Addr().String(),
		logs:     new(logBuffer),
		served:   make(chan error, 1),
	}
	var ctx context.Context
	ctx, r.cancel = context.WithCancel(context.Background())
	log := r.logs.logger()
	cfg := serveConfig{
		flushInterval:   250 * time.Millisecond,
		dataDir:         t.TempDir(),
		workloadTTL:     10 * time.Minute,
		persistInterval: time.Hour,
		kube:            kube,
		tlsAuto: &tlsAutoConfig{
			Hosts:           certrot.DefaultServerHosts,
			SignerName:      certrot.DefaultSignerName,
			AllowedUsername: certrot.DefaultAllowedUsername,
			Namespace:       certrot.DefaultNamespace,
			CASecret:        certrot.DefaultCASecretName,
			LeafTTL:         time.Hour,
		},
	}
	go func() { r.served <- serveWithConfig(ctx, grpcLis, httpLis, cfg, nil, log) }()
	t.Cleanup(func() { _ = r.shutdown(t) })

	r.logs.waitFor(t, "automatic mTLS enabled")

	sec, err := kube.CoreV1().Secrets(certrot.DefaultNamespace).Get(context.Background(), certrot.DefaultCASecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get published CA secret: %v", err)
	}
	if len(sec.Data[certrot.DefaultCAFilename]) == 0 {
		t.Fatalf("published CA secret missing %s", certrot.DefaultCAFilename)
	}
	if _, hasKey := sec.Data[certrot.DefaultCAKeyFilename]; hasKey {
		t.Fatalf("published CA secret leaked %s", certrot.DefaultCAKeyFilename)
	}

	csrClient := certrot.NewCSRClient(kube, certrot.ClientConfig{
		NodeName:     "node-a",
		ServerName:   certrot.DefaultServerHosts[2], // nucleusd.autonoma-system.svc
		SignerName:   certrot.DefaultSignerName,
		Namespace:    certrot.DefaultNamespace,
		CASecretName: certrot.DefaultCASecretName,
		LeafTTL:      time.Hour,
		Logger:       log,
	})
	bootCtx, bootCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer bootCancel()
	if err := csrClient.Bootstrap(bootCtx); err != nil {
		t.Fatalf("CSRClient.Bootstrap: %v", err)
	}

	conn := newConn(t, r.grpcAddr, credentials.NewTLS(csrClient.TLSConfig()))
	streamOneBatch(t, conn)
	wantWorkloadOverHTTP(t, r.httpAddr)

	if recs := r.logs.find(t, "tls handshake failed"); len(recs) != 0 {
		t.Errorf("CSR client logged handshake failures: %v", recs)
	}
	conn.Close()
	if err := r.shutdown(t); err != nil {
		t.Errorf("serveWithConfig returned %v after a requested shutdown", err)
	}
}
