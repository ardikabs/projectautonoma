package nucleus

import (
	"crypto/tls"
	"log/slog"
	"net"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/credentials"
)

const (
	// maxLoggedErrLen caps the handshake error text in a log line. crypto/tls
	// puts client-supplied data into some errors (the ALPN one lists every
	// protocol the client offered), and that data arrives before the client
	// has authenticated, so the size of the line must not be the client's call.
	maxLoggedErrLen  = 256
	truncationMarker = "...(truncated)"

	// logBurst and logRate bound the failure lines per process: a bucket of
	// logBurst lines that refills at logRate per second. Anyone who can reach
	// the port can cause a failed handshake, so the log must not grow with
	// their effort.
	logBurst = 10
	logRate  = 10 // lines per second

	// summaryEvery is the shortest time between two suppression summaries, so
	// a sustained flood costs at most one extra line per second.
	summaryEvery = time.Second
)

// NewServerCredentials returns the transport credentials for the ingest
// listener: credentials.NewTLS(cfg), with failed handshakes logged at Info with
// the peer address and the reason.
//
// grpc-go reports a failed server handshake only through its own logger, at a
// level that is off by default, so without this a receptord with the wrong
// certificate is refused with nothing in nucleusd's log. The failures worth
// seeing here are a client certificate that the CA did not sign, a client that
// sent no certificate, and plaintext or older-TLS clients. A peer that opens a
// connection and closes it, such as a port scan, is logged too (reason EOF).
// The level is Info, not Warn: anyone who can reach the port can produce one.
//
// Because of that the output is bounded. The reason is cut to 256 bytes (the
// error returned to grpc is not changed). At most 10 failures per second are
// logged, with a burst of 10, counted across all connections of the process;
// the rest are only counted. When logging resumes after dropping some, one
// line "tls handshake failures suppressed" with count=N comes first, at most
// once a second. Failures dropped and then followed by silence are not
// reported until the next failure.
//
// A handshake that fails on the client side only, for example because it does
// not trust nucleusd's certificate, is not seen here: the server logs nothing
// for it beyond what the client's own logs say.
func NewServerCredentials(cfg *tls.Config, log *slog.Logger) credentials.TransportCredentials {
	return newServerCredentials(cfg, log, time.Now)
}

// newServerCredentials takes the clock that spaces the log lines, for tests.
func newServerCredentials(cfg *tls.Config, log *slog.Logger, now func() time.Time) credentials.TransportCredentials {
	return handshakeLogger{TransportCredentials: credentials.NewTLS(cfg), failures: newFailureLogger(log, now)}
}

type handshakeLogger struct {
	credentials.TransportCredentials
	failures *failureLogger
}

func (c handshakeLogger) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ServerHandshake(raw)
	if err != nil {
		c.failures.record(raw.RemoteAddr().String(), err)
	}
	return conn, info, err
}

// Clone shares the failure logger: the limit is per process, not per copy.
func (c handshakeLogger) Clone() credentials.TransportCredentials {
	return handshakeLogger{TransportCredentials: c.TransportCredentials.Clone(), failures: c.failures}
}

// failureLogger writes the handshake failure lines, within the limits above.
type failureLogger struct {
	log *slog.Logger
	now func() time.Time

	mu          sync.Mutex
	tokens      float64   // lines that may be logged right now
	refilled    time.Time // when tokens was last topped up
	suppressed  int       // failures dropped since the last summary
	lastSummary time.Time
}

func newFailureLogger(log *slog.Logger, now func() time.Time) *failureLogger {
	return &failureLogger{log: log, now: now, tokens: logBurst, refilled: now()}
}

func (f *failureLogger) record(peer string, err error) {
	dropped, ok := f.admit()
	if !ok {
		return
	}
	if dropped > 0 {
		f.log.Info("tls handshake failures suppressed", "count", dropped)
	}
	f.log.Info("tls handshake failed", "peer", peer, "err", truncateErr(err.Error()))
}

// admit takes a token for one line. When it has none the failure is counted
// and ok is false. When it has one, dropped is the number of failures to
// report in a summary that goes first, or 0 if none is due.
func (f *failureLogger) admit() (dropped int, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if elapsed := now.Sub(f.refilled); elapsed > 0 {
		f.tokens = min(logBurst, f.tokens+elapsed.Seconds()*logRate)
	}
	f.refilled = now
	if f.tokens < 1 {
		f.suppressed++
		return 0, false
	}
	f.tokens--
	if f.suppressed > 0 && now.Sub(f.lastSummary) >= summaryEvery {
		dropped, f.suppressed, f.lastSummary = f.suppressed, 0, now
	}
	return dropped, true
}

// truncateErr cuts s to maxLoggedErrLen bytes, at a rune boundary, and marks
// the cut.
func truncateErr(s string) string {
	if len(s) <= maxLoggedErrLen {
		return s
	}
	cut := maxLoggedErrLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncationMarker
}
