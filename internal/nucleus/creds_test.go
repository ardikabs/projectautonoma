package nucleus

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/credentials"

	"github.com/ardikabs/projectautonoma/internal/tlsconf"
	"github.com/ardikabs/projectautonoma/internal/tlsconf/tlstest"
)

// logBuffer collects JSON log lines; it is safe for the goroutines gRPC runs
// handshakes in.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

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

func newServerCreds(t *testing.T, pki *tlstest.PKI, log *slog.Logger) credentials.TransportCredentials {
	t.Helper()
	cfg, err := tlsconf.ServerConfig(pki.Server)
	if err != nil {
		t.Fatal(err)
	}
	return NewServerCredentials(cfg, log)
}

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// failHandshake makes one handshake fail with a plaintext request.
func failHandshake(t *testing.T, creds credentials.TransportCredentials) {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer client.Close()
		_, _ = client.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	}()
	if _, _, err := creds.ServerHandshake(server); err == nil {
		t.Fatal("a plaintext request completed a TLS handshake")
	}
}

func messages(recs []map[string]any, msg string) []map[string]any {
	var out []map[string]any
	for _, r := range recs {
		if r["msg"] == msg {
			out = append(out, r)
		}
	}
	return out
}

func TestServerCredentialsLogHandshakeFailureAtInfo(t *testing.T) {
	pki := tlstest.NewPKI(t)

	for _, tc := range []struct {
		name string
		// dial speaks to the server side of the pipe and returns.
		dial func(t *testing.T, conn net.Conn)
		want string
	}{
		{
			name: "not TLS at all",
			dial: func(t *testing.T, conn net.Conn) { _, _ = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n")) },
			want: "does not look like a TLS handshake",
		},
		{
			name: "client certificate from another CA",
			dial: func(t *testing.T, conn net.Conn) {
				cfg, err := tlsconf.ClientConfig(pki.ClientFromOtherCA(t), tlstest.ServerDNS)
				if err != nil {
					t.Error(err)
					return
				}
				c := tls.Client(conn, cfg)
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if err := c.Handshake(); err == nil {
					// TLS 1.3: the client finishes first; the rejection is
					// the alert it reads next.
					_, _ = c.Read(make([]byte, 1))
				}
			},
			want: "unknown authority",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs logBuffer
			creds := newServerCreds(t, pki, slog.New(slog.NewJSONHandler(&logs, nil)))

			client, server := net.Pipe()
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(5 * time.Second))
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer client.Close()
				tc.dial(t, client)
			}()

			conn, info, err := creds.ServerHandshake(server)
			if err == nil {
				t.Fatalf("handshake succeeded, conn=%v info=%v", conn, info)
			}
			<-done

			recs := logs.records(t)
			if len(recs) != 1 {
				t.Fatalf("got %d log records, want 1: %v", len(recs), recs)
			}
			rec := recs[0]
			if rec["level"] != "INFO" || rec["msg"] != "tls handshake failed" {
				t.Errorf("record = %v, want an INFO %q", rec, "tls handshake failed")
			}
			if rec["peer"] != server.RemoteAddr().String() {
				t.Errorf("peer = %v, want %q", rec["peer"], server.RemoteAddr().String())
			}
			if reason, _ := rec["err"].(string); !strings.Contains(reason, tc.want) {
				t.Errorf("err = %q, want it to contain %q", reason, tc.want)
			}
		})
	}
}

func TestServerCredentialsStaySilentOnSuccess(t *testing.T) {
	pki := tlstest.NewPKI(t)
	var logs logBuffer
	creds := newServerCreds(t, pki, slog.New(slog.NewJSONHandler(&logs, nil)))

	clientCfg, err := tlsconf.ClientConfig(pki.Client, tlstest.ServerDNS)
	if err != nil {
		t.Fatal(err)
	}
	clientCfg.NextProtos = []string{"h2"} // grpc-go refuses a TLS peer that did not negotiate ALPN
	client, server := net.Pipe()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer client.Close()
		c := tls.Client(client, clientCfg)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = c.Handshake()
	}()

	conn, info, err := creds.ServerHandshake(server)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer conn.Close()

	tlsInfo, ok := info.(credentials.TLSInfo)
	if !ok || tlsInfo.State.Version != tls.VersionTLS13 {
		t.Fatalf("auth info = %#v, want TLS 1.3 info", info)
	}
	if len(tlsInfo.State.PeerCertificates) != 1 || tlsInfo.State.PeerCertificates[0].SerialNumber.Int64() != tlstest.ClientSerial {
		t.Errorf("peer certificates = %v, want the client leaf", tlsInfo.State.PeerCertificates)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pki.CA.PEM)
	if _, err := tlsInfo.State.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("peer certificate does not verify against the CA: %v", err)
	}
	if recs := logs.records(t); len(recs) != 0 {
		t.Errorf("a successful handshake logged %v", recs)
	}
}

// crypto/tls puts what the client sent into some errors; the ALPN one lists
// every protocol offered. A hostile client must not get to size a log line.
func TestServerCredentialsTruncateTheLoggedReason(t *testing.T) {
	pki := tlstest.NewPKI(t)
	var logs logBuffer
	creds := newServerCreds(t, pki, slog.New(slog.NewJSONHandler(&logs, nil)))

	protos := make([]string, 2000)
	for i := range protos {
		protos[i] = fmt.Sprintf("hostile-protocol-%04d", i)
	}
	clientCfg, err := tlsconf.ClientConfig(pki.Client, tlstest.ServerDNS)
	if err != nil {
		t.Fatal(err)
	}
	clientCfg.NextProtos = protos

	client, server := net.Pipe()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer client.Close()
		c := tls.Client(client, clientCfg)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = c.Handshake()
	}()

	_, _, hsErr := creds.ServerHandshake(server)
	if hsErr == nil {
		t.Fatal("handshake succeeded")
	}
	if len(hsErr.Error()) < 10_000 {
		t.Fatalf("the handshake error is only %d bytes: the test no longer shows crypto/tls echoing the client's list", len(hsErr.Error()))
	}

	recs := messages(logs.records(t), "tls handshake failed")
	if len(recs) != 1 {
		t.Fatalf("got %d failure records, want 1: %v", len(recs), logs.records(t))
	}
	reason, _ := recs[0]["err"].(string)
	if len(reason) > maxLoggedErrLen+len(truncationMarker) {
		t.Errorf("logged err is %d bytes, want at most %d", len(reason), maxLoggedErrLen+len(truncationMarker))
	}
	if !strings.HasSuffix(reason, truncationMarker) {
		t.Errorf("logged err %q does not end with the truncation marker", reason[len(reason)-20:])
	}
	if !strings.HasPrefix(reason, "tls: client requested unsupported application protocols") {
		t.Errorf("logged err starts %q, want the start of the real reason kept", reason[:60])
	}
}

func TestTruncateKeepsShortTextAndWholeRunes(t *testing.T) {
	if got := truncateErr("short"); got != "short" {
		t.Errorf("short text became %q", got)
	}
	exact := strings.Repeat("a", maxLoggedErrLen)
	if got := truncateErr(exact); got != exact {
		t.Error("text of exactly the limit was cut")
	}
	// A cut that would land inside a multi-byte rune backs up to its start.
	multi := strings.Repeat("\u00e9", maxLoggedErrLen) // 2 bytes each
	got := truncateErr(multi)
	body := strings.TrimSuffix(got, truncationMarker)
	if !utf8.ValidString(body) || len(body) > maxLoggedErrLen || len(got) > maxLoggedErrLen+len(truncationMarker) {
		t.Errorf("multi-byte text cut to %d bytes, valid=%v", len(body), utf8.ValidString(body))
	}
}

func TestServerCredentialsRateLimitFailureLogs(t *testing.T) {
	pki := tlstest.NewPKI(t)
	cfg, err := tlsconf.ServerConfig(pki.Server)
	if err != nil {
		t.Fatal(err)
	}
	var logs logBuffer
	clock := newFakeClock()
	creds := newServerCredentials(cfg, slog.New(slog.NewJSONHandler(&logs, nil)), clock.Now)

	// A burst of 100 inside one instant: the first logBurst are logged, the
	// rest only counted, and no summary yet (nothing has resumed).
	for range 100 {
		failHandshake(t, creds)
	}
	recs := logs.records(t)
	if n := len(messages(recs, "tls handshake failed")); n != logBurst {
		t.Errorf("logged %d failures out of 100, want the burst of %d", n, logBurst)
	}
	if n := len(messages(recs, "tls handshake failures suppressed")); n != 0 {
		t.Errorf("got %d summary lines before logging resumed, want 0", n)
	}
	if len(recs) != logBurst {
		t.Fatalf("got %d records, want %d: %v", len(recs), logBurst, recs)
	}

	// A second later logging resumes, led by one summary of what was dropped.
	clock.Advance(time.Second)
	failHandshake(t, creds)
	recs = logs.records(t)[logBurst:]
	if len(recs) != 2 || recs[0]["msg"] != "tls handshake failures suppressed" || recs[1]["msg"] != "tls handshake failed" {
		t.Fatalf("after the pause got %v, want a summary then the failure", recs)
	}
	if recs[0]["level"] != "INFO" || recs[0]["count"] != float64(90) {
		t.Errorf("summary = %v, want INFO with count 90", recs[0])
	}

	// The count restarts: a quiet stretch logs plainly, no summary.
	clock.Advance(time.Second)
	failHandshake(t, creds)
	if all := logs.records(t); len(all) != logBurst+3 || all[len(all)-1]["msg"] != "tls handshake failed" {
		t.Errorf("got %d records (last %v), want one more failure line and no summary", len(all), all[len(all)-1])
	}
}

// Tokens come back at logRate per second, so half a second buys half a burst.
func TestFailureLoggerRefill(t *testing.T) {
	var logs logBuffer
	clock := newFakeClock()
	f := newFailureLogger(slog.New(slog.NewJSONHandler(&logs, nil)), clock.Now)
	record := func(n int) {
		for range n {
			f.record("peer", errors.New("boom"))
		}
	}

	record(logBurst + 5) // 5 dropped
	clock.Advance(500 * time.Millisecond)
	record(8) // 5 tokens back: 5 logged after the summary, 3 dropped
	recs := logs.records(t)
	if got := len(messages(recs, "tls handshake failed")); got != logBurst+5 {
		t.Errorf("logged %d failures, want %d", got, logBurst+5)
	}
	if sum := messages(recs, "tls handshake failures suppressed"); len(sum) != 1 || sum[0]["count"] != float64(5) {
		t.Errorf("summaries = %v, want one with count 5", sum)
	}

	// A later pause reports the 3 that were dropped in between, and the
	// bucket never holds more than the burst however long it was idle.
	clock.Advance(time.Hour)
	record(logBurst + 1)
	recs = logs.records(t)
	if sum := messages(recs, "tls handshake failures suppressed"); len(sum) != 2 || sum[1]["count"] != float64(3) {
		t.Errorf("summaries = %v, want a second with count 3", sum)
	}
	if got := len(messages(recs, "tls handshake failed")); got != logBurst+5+logBurst {
		t.Errorf("logged %d failures after the long idle, want a burst of %d more (%d)", got, logBurst, logBurst+5+logBurst)
	}
}
