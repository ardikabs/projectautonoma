package tlsconf_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ardikabs/projectautonoma/internal/tlsconf"
	"github.com/ardikabs/projectautonoma/internal/tlsconf/tlstest"
)

const (
	serverSerial = tlstest.ServerSerial
	clientSerial = tlstest.ClientSerial
	serverDNS    = tlstest.ServerDNS
	clientDNS    = tlstest.ClientDNS
)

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

// recordHandler keeps the messages of the records at or above Warn.
type recordHandler struct {
	mu    *sync.Mutex
	warns *[]string
}

func newRecordHandler() (*recordHandler, func() []string) {
	h := &recordHandler{mu: &sync.Mutex{}, warns: new([]string)}
	return h, func() []string {
		h.mu.Lock()
		defer h.mu.Unlock()
		return append([]string(nil), *h.warns...)
	}
}

func (h *recordHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level < slog.LevelWarn {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	msg := r.Message
	r.Attrs(func(a slog.Attr) bool {
		msg += " " + a.Key + "=" + a.Value.String()
		return true
	})
	*h.warns = append(*h.warns, msg)
	return nil
}

func (h *recordHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordHandler) WithGroup(string) slog.Handler      { return h }

// fixture is a CA with a server and a client leaf written to files.
type fixture struct{ *tlstest.PKI }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return &fixture{tlstest.NewPKI(t)}
}

func (fx *fixture) serverConfig(t *testing.T, opts ...tlsconf.Option) *tls.Config {
	t.Helper()
	cfg, err := tlsconf.ServerConfig(fx.Server, opts...)
	if err != nil {
		t.Fatalf("ServerConfig: %v", err)
	}
	return cfg
}

func (fx *fixture) clientConfig(t *testing.T, serverName string, opts ...tlsconf.Option) *tls.Config {
	t.Helper()
	cfg, err := tlsconf.ClientConfig(fx.Client, serverName, opts...)
	if err != nil {
		t.Fatalf("ClientConfig: %v", err)
	}
	return cfg
}

// outcome is what one loopback handshake looked like from each side.
type outcome struct {
	clientErr error    // dial, handshake or the first read after it
	serverErr error    // handshake or the write after it
	seenByCli *big.Int // serial of the server leaf, nil when the client got none
	seenBySrv *big.Int // serial of the client leaf, nil when the server got none
}

// handshake runs one connection over a loopback listener. TLS 1.3 clients
// finish their handshake before the server verifies the client certificate,
// so the server writes a byte after its handshake and the client reads it:
// a server-side rejection then shows up on the client as the alert it read.
func handshake(t *testing.T, srv, cli *tls.Config) outcome {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type srvResult struct {
		err  error
		seen *big.Int
	}
	srvCh := make(chan srvResult, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		defer raw.Close()
		conn := raw.(*tls.Conn)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := conn.Handshake(); err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		var seen *big.Int
		if peers := conn.ConnectionState().PeerCertificates; len(peers) > 0 {
			seen = peers[0].SerialNumber
		}
		_, err = conn.Write([]byte{1})
		srvCh <- srvResult{err: err, seen: seen}
	}()

	var out outcome
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", ln.Addr().String(), cli)
	if err != nil {
		out.clientErr = err
	} else {
		defer conn.Close()
		if peers := conn.ConnectionState().PeerCertificates; len(peers) > 0 {
			out.seenByCli = peers[0].SerialNumber
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			out.clientErr = err
		}
	}

	select {
	case r := <-srvCh:
		out.serverErr, out.seenBySrv = r.err, r.seen
	case <-time.After(10 * time.Second):
		t.Fatal("server side of the handshake did not finish")
	}
	return out
}

func wantServes(t *testing.T, o outcome, server, client int64) {
	t.Helper()
	if o.clientErr != nil || o.serverErr != nil {
		t.Fatalf("handshake failed: client=%v server=%v", o.clientErr, o.serverErr)
	}
	if o.seenByCli == nil || o.seenByCli.Int64() != server {
		t.Errorf("client saw server serial %v, want %d", o.seenByCli, server)
	}
	if o.seenBySrv == nil || o.seenBySrv.Int64() != client {
		t.Errorf("server saw client serial %v, want %d", o.seenBySrv, client)
	}
}

func TestHandshakeSucceeds(t *testing.T) {
	fx := newFixture(t)
	o := handshake(t, fx.serverConfig(t), fx.clientConfig(t, serverDNS))
	wantServes(t, o, serverSerial, clientSerial)
}

func TestConfigsAreTLS13AndStrict(t *testing.T) {
	fx := newFixture(t)
	srv, cli := fx.serverConfig(t), fx.clientConfig(t, serverDNS)

	if srv.MinVersion != tls.VersionTLS13 || cli.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion server=%#x client=%#x, want TLS 1.3", srv.MinVersion, cli.MinVersion)
	}
	if srv.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Errorf("server ClientAuth = %v, want RequireAndVerifyClientCert", srv.ClientAuth)
	}
	if srv.ClientCAs == nil || cli.RootCAs == nil {
		t.Error("ClientCAs or RootCAs is nil: the CA file was not loaded")
	}
	if cli.InsecureSkipVerify {
		t.Error("client config sets InsecureSkipVerify")
	}
	if cli.ServerName != serverDNS {
		t.Errorf("client ServerName = %q, want %q", cli.ServerName, serverDNS)
	}
}

func TestClientCertFromOtherCARejected(t *testing.T) {
	fx := newFixture(t)
	// The client still trusts the right CA for the server; only its own
	// certificate comes from the wrong one.
	fx.Client = fx.ClientFromOtherCA(t)

	o := handshake(t, fx.serverConfig(t), fx.clientConfig(t, serverDNS))

	if o.serverErr == nil {
		t.Fatal("server accepted a client certificate from another CA")
	}
	if !strings.Contains(o.serverErr.Error(), "unknown authority") {
		t.Errorf("server error %q does not name the cause (unknown authority)", o.serverErr)
	}
	if o.clientErr == nil {
		t.Error("client saw no failure after the server rejected it")
	}
}

func TestClientWithoutCertificateRejected(t *testing.T) {
	fx := newFixture(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(fx.CA.PEM)
	anonymous := &tls.Config{RootCAs: pool, ServerName: serverDNS, MinVersion: tls.VersionTLS13}

	o := handshake(t, fx.serverConfig(t), anonymous)

	if o.serverErr == nil {
		t.Fatal("server accepted a client that presented no certificate")
	}
	if !strings.Contains(o.serverErr.Error(), "certificate") {
		t.Errorf("server error %q does not name the missing certificate", o.serverErr)
	}
}

func TestServerCertFromOtherCARejected(t *testing.T) {
	fx := newFixture(t)
	other := tlstest.NewCA(t, "unrelated-ca")
	sc, sk := other.IssueServer(t, 300, serverDNS)
	fx.Server = tlstest.WriteFiles(t, fx.CA.PEM, sc, sk)

	o := handshake(t, fx.serverConfig(t), fx.clientConfig(t, serverDNS))

	if o.clientErr == nil {
		t.Fatal("client accepted a server certificate from another CA")
	}
	if !strings.Contains(o.clientErr.Error(), "unknown authority") {
		t.Errorf("client error %q does not name the cause (unknown authority)", o.clientErr)
	}
}

func TestServerNameMismatchRejected(t *testing.T) {
	fx := newFixture(t)
	const wrong = "impostor.example.svc"

	o := handshake(t, fx.serverConfig(t), fx.clientConfig(t, wrong))

	if o.clientErr == nil {
		t.Fatal("client accepted a server certificate for another name")
	}
	if !strings.Contains(o.clientErr.Error(), wrong) {
		t.Errorf("client error %q does not name the expected server name %q", o.clientErr, wrong)
	}
	if o.seenByCli != nil {
		t.Errorf("client completed the handshake, saw serial %v", o.seenByCli)
	}
}

func TestRefusesBelowTLS13(t *testing.T) {
	fx := newFixture(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(fx.CA.PEM)

	t.Run("server refuses a TLS 1.2 client", func(t *testing.T) {
		cc, ck := fx.CA.IssueClient(t, 201, clientDNS)
		pair, err := tls.X509KeyPair(cc, ck)
		if err != nil {
			t.Fatal(err)
		}
		legacy := &tls.Config{
			RootCAs:      pool,
			ServerName:   serverDNS,
			Certificates: []tls.Certificate{pair},
			MaxVersion:   tls.VersionTLS12,
		}
		o := handshake(t, fx.serverConfig(t), legacy)
		if o.serverErr == nil || o.clientErr == nil {
			t.Fatalf("TLS 1.2 handshake was not refused: client=%v server=%v", o.clientErr, o.serverErr)
		}
		if !strings.Contains(o.serverErr.Error(), "version") {
			t.Errorf("server error %q does not name the protocol version", o.serverErr)
		}
	})

	t.Run("client refuses a TLS 1.2 server", func(t *testing.T) {
		sc, sk := fx.CA.IssueServer(t, 101, serverDNS)
		pair, err := tls.X509KeyPair(sc, sk)
		if err != nil {
			t.Fatal(err)
		}
		legacy := &tls.Config{
			Certificates: []tls.Certificate{pair},
			MaxVersion:   tls.VersionTLS12,
		}
		o := handshake(t, legacy, fx.clientConfig(t, serverDNS))
		if o.clientErr == nil {
			t.Fatal("client completed a TLS 1.2 handshake")
		}
		if !strings.Contains(o.clientErr.Error(), "version") {
			t.Errorf("client error %q does not name the protocol version", o.clientErr)
		}
	})
}

// TestRotationPicksUpNewCertificate rotates one side's files at a time and
// reads the new serial from the other side of the handshake.
func TestRotationPicksUpNewCertificate(t *testing.T) {
	for _, side := range []string{"server", "client"} {
		t.Run(side, func(t *testing.T) {
			fx := newFixture(t)
			clock := newFakeClock()
			opts := []tlsconf.Option{tlsconf.WithClock(clock.Now), tlsconf.WithLogger(slog.New(slog.DiscardHandler))}
			srv := fx.serverConfig(t, opts...)
			cli := fx.clientConfig(t, serverDNS, opts...)

			wantServes(t, handshake(t, srv, cli), serverSerial, clientSerial)

			// Rewrite the rotated side with a new serial from the same CA.
			wantServer, wantClient := serverSerial, clientSerial
			if side == "server" {
				wantServer = 101
				c, k := fx.CA.IssueServer(t, wantServer, serverDNS)
				tlstest.RewriteKeyPair(t, fx.Server, c, k, 1)
			} else {
				wantClient = 201
				c, k := fx.CA.IssueClient(t, wantClient, clientDNS)
				tlstest.RewriteKeyPair(t, fx.Client, c, k, 1)
			}

			// Inside the 30 s window the files are not even looked at.
			clock.Advance(29 * time.Second)
			wantServes(t, handshake(t, srv, cli), serverSerial, clientSerial)

			clock.Advance(2 * time.Second)
			wantServes(t, handshake(t, srv, cli), wantServer, wantClient)
		})
	}
}

func TestCorruptRewriteKeepsPreviousCertificate(t *testing.T) {
	for _, damage := range []struct {
		name  string
		apply func(t *testing.T, f tlsconf.Files, good, goodKey []byte)
	}{
		{"garbage certificate", func(t *testing.T, f tlsconf.Files, _, goodKey []byte) {
			tlstest.RewriteKeyPair(t, f, []byte("not a certificate"), goodKey, 1)
		}},
		{"truncated certificate", func(t *testing.T, f tlsconf.Files, good, goodKey []byte) {
			tlstest.RewriteKeyPair(t, f, good[:len(good)/2], goodKey, 1)
		}},
		{"empty key", func(t *testing.T, f tlsconf.Files, good, _ []byte) {
			tlstest.RewriteKeyPair(t, f, good, nil, 1)
		}},
	} {
		t.Run(damage.name, func(t *testing.T) {
			fx := newFixture(t)
			clock := newFakeClock()
			h, warns := newRecordHandler()
			opts := []tlsconf.Option{tlsconf.WithClock(clock.Now), tlsconf.WithLogger(slog.New(h))}
			srv := fx.serverConfig(t, opts...)
			cli := fx.clientConfig(t, serverDNS, opts...)

			nextCert, nextKey := fx.CA.IssueServer(t, 102, serverDNS)
			damage.apply(t, fx.Server, nextCert, nextKey)

			clock.Advance(31 * time.Second)
			wantServes(t, handshake(t, srv, cli), serverSerial, clientSerial)
			if got := warns(); len(got) != 1 {
				t.Fatalf("got %d warnings after the corrupt rewrite, want 1: %q", len(got), got)
			}

			// The same broken files are not retried or re-reported.
			clock.Advance(31 * time.Second)
			wantServes(t, handshake(t, srv, cli), serverSerial, clientSerial)
			if got := warns(); len(got) != 1 {
				t.Errorf("got %d warnings for an unchanged broken file, want still 1: %q", len(got), got)
			}

			// A good rewrite later is picked up.
			tlstest.RewriteKeyPair(t, fx.Server, nextCert, nextKey, 2)
			clock.Advance(31 * time.Second)
			wantServes(t, handshake(t, srv, cli), 102, clientSerial)
			if got := warns(); len(got) != 1 {
				t.Errorf("got %d warnings after recovery, want still 1: %q", len(got), got)
			}
		})
	}
}

func TestMissingFileKeepsPreviousCertificate(t *testing.T) {
	fx := newFixture(t)
	clock := newFakeClock()
	h, warns := newRecordHandler()
	srv := fx.serverConfig(t, tlsconf.WithClock(clock.Now), tlsconf.WithLogger(slog.New(h)))
	cli := fx.clientConfig(t, serverDNS)

	if err := os.Remove(fx.Server.Key); err != nil {
		t.Fatal(err)
	}
	clock.Advance(31 * time.Second)

	wantServes(t, handshake(t, srv, cli), serverSerial, clientSerial)
	if got := warns(); len(got) != 1 {
		t.Errorf("got %d warnings for a missing key file, want 1: %q", len(got), got)
	}
}

func TestConstructionErrors(t *testing.T) {
	fx := newFixture(t)
	other := tlstest.NewCA(t, "unrelated-ca")
	_, strayKey := other.IssueServer(t, 1, serverDNS)

	build := map[string]func(tlsconf.Files) error{
		"server": func(f tlsconf.Files) error { _, err := tlsconf.ServerConfig(f); return err },
		"client": func(f tlsconf.Files) error { _, err := tlsconf.ClientConfig(f, serverDNS); return err },
	}
	for name, run := range build {
		for _, tc := range []struct {
			name   string
			mutate func(t *testing.T, f *tlsconf.Files)
			want   string
		}{
			{"missing CA file", func(t *testing.T, f *tlsconf.Files) { f.CA += ".missing" }, "CA"},
			{"CA file is not PEM", func(t *testing.T, f *tlsconf.Files) { writeFile(t, f.CA, []byte("nope")) }, "CA"},
			{"missing certificate", func(t *testing.T, f *tlsconf.Files) { f.Cert += ".missing" }, "tls.crt"},
			{"missing key", func(t *testing.T, f *tlsconf.Files) { f.Key += ".missing" }, "tls.key"},
			{"key does not match certificate", func(t *testing.T, f *tlsconf.Files) { writeFile(t, f.Key, strayKey) }, "private key"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				files := fx.Server
				if name == "client" {
					files = fx.Client
				}
				// Work on a private copy so cases do not leak into each other.
				files = tlstest.WriteFiles(t, fx.CA.PEM, readFile(t, files.Cert), readFile(t, files.Key))
				tc.mutate(t, &files)
				err := run(files)
				if err == nil {
					t.Fatal("got nil error")
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("error %q does not mention %q", err, tc.want)
				}
			})
		}
	}

	t.Run("client with empty server name", func(t *testing.T) {
		if _, err := tlsconf.ClientConfig(fx.Client, ""); err == nil {
			t.Fatal("got nil error")
		}
	})
}

// TestConcurrentUse has handshakes' certificate callbacks race with rewrites
// and the advancing clock; run it with -race.
func TestConcurrentUse(t *testing.T) {
	fx := newFixture(t)
	clock := newFakeClock()
	opts := []tlsconf.Option{tlsconf.WithClock(clock.Now), tlsconf.WithLogger(slog.New(slog.DiscardHandler))}
	srv := fx.serverConfig(t, opts...)
	cli := fx.clientConfig(t, serverDNS, opts...)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				clock.Advance(time.Second)
				if i%2 == 0 {
					if c, err := srv.GetCertificate(nil); err != nil || c == nil {
						t.Errorf("GetCertificate = %v, %v", c, err)
						return
					}
				} else {
					if c, err := cli.GetClientCertificate(nil); err != nil || c == nil {
						t.Errorf("GetClientCertificate = %v, %v", c, err)
						return
					}
				}
			}
		}(i)
	}

	const last = 15
	for gen := 1; gen <= last; gen++ {
		c, k := fx.CA.IssueServer(t, serverSerial+int64(gen), serverDNS)
		tlstest.RewriteKeyPair(t, fx.Server, c, k, gen)
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()

	clock.Advance(time.Minute)
	got, err := srv.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := serverSerial + last; got.Leaf.SerialNumber.Int64() != want {
		t.Errorf("final serial %v, want %d", got.Leaf.SerialNumber, want)
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}
