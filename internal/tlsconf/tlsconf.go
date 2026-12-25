// Package tlsconf builds the TLS 1.3 configs for the mTLS link between
// receptord (client) and nucleusd (server).
//
// Both configs verify the peer against a CA file and present a certificate and
// key read from files. The certificate and key are re-read when either file's
// modification time or size changes, looked at no more than once every 30
// seconds, so a rotated Secret is picked up without a restart. A reload that
// fails (a half-written or invalid file, or a missing one) keeps the previous
// certificate and logs one warning; an unchanged broken file is not retried or
// reported again until it changes.
//
// The CA file is read once, when the config is built. Rotating the CA needs a
// restart: that is out of scope here.
package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// reloadInterval is the shortest time between two looks at the key pair files.
const reloadInterval = 30 * time.Second

// Files are the paths of the PEM files a config reads.
type Files struct {
	CA   string // certificate authority that signs the peer's certificate
	Cert string // this side's certificate chain
	Key  string // the private key for Cert
}

// Option configures a config built by ServerConfig or ClientConfig.
type Option func(*options)

type options struct {
	now func() time.Time
	log *slog.Logger
}

// WithClock sets the clock that spaces the file checks (default time.Now).
// Tests use it to cross the 30 second window without waiting.
func WithClock(now func() time.Time) Option {
	return func(o *options) {
		if now != nil {
			o.now = now
		}
	}
}

// WithLogger sets the logger for reload results (default slog.Default).
func WithLogger(l *slog.Logger) Option {
	return func(o *options) {
		if l != nil {
			o.log = l
		}
	}
}

// ServerConfig returns a server config that requires and verifies a client
// certificate against the CA file and serves the reloadable key pair. It fails
// if the CA, certificate or key cannot be read now.
func ServerConfig(f Files, opts ...Option) (*tls.Config, error) {
	pool, err := loadPool(f.CA)
	if err != nil {
		return nil, err
	}
	kp, err := newKeyPair(f, newOptions(opts))
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      pool,
		GetCertificate: kp.serverCertificate,
	}, nil
}

// ClientConfig returns a client config that verifies the server certificate
// against the CA file and the given server name, and presents the reloadable
// key pair when the server asks for one. It fails if serverName is empty or
// the CA, certificate or key cannot be read now.
func ClientConfig(f Files, serverName string, opts ...Option) (*tls.Config, error) {
	if serverName == "" {
		return nil, errors.New("server name must not be empty")
	}
	pool, err := loadPool(f.CA)
	if err != nil {
		return nil, err
	}
	kp, err := newKeyPair(f, newOptions(opts))
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		RootCAs:              pool,
		ServerName:           serverName,
		GetClientCertificate: kp.clientCertificate,
	}, nil
}

func newOptions(opts []Option) options {
	o := options{now: time.Now, log: slog.Default()}
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

func loadPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("CA file %s holds no PEM certificate", path)
	}
	return pool, nil
}

// fileStamp identifies one version of a file. The size is there for
// filesystems whose timestamps are too coarse to tell two quick writes apart.
type fileStamp struct {
	modNano int64
	size    int64
}

// stamp identifies one version of the certificate and key files together.
type stamp struct {
	cert, key fileStamp
}

func statFile(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{modNano: fi.ModTime().UnixNano(), size: fi.Size()}, nil
}

// keyPair serves the certificate from Cert and Key, re-reading them when they
// change.
type keyPair struct {
	files Files
	now   func() time.Time
	log   *slog.Logger

	mu      sync.Mutex
	cert    *tls.Certificate
	seen    stamp     // version last loaded or attempted
	checked time.Time // when the files were last looked at
}

func newKeyPair(f Files, o options) (*keyPair, error) {
	kp := &keyPair{files: f, now: o.now, log: o.log}
	st, err := kp.stat()
	if err != nil {
		return nil, err
	}
	cert, err := kp.load()
	if err != nil {
		return nil, err
	}
	kp.cert, kp.seen, kp.checked = cert, st, kp.now()
	return kp, nil
}

func (k *keyPair) stat() (stamp, error) {
	var st stamp
	var err error
	if st.cert, err = statFile(k.files.Cert); err != nil {
		return stamp{}, fmt.Errorf("stat certificate: %w", err)
	}
	if st.key, err = statFile(k.files.Key); err != nil {
		return stamp{}, fmt.Errorf("stat key: %w", err)
	}
	return st, nil
}

func (k *keyPair) load() (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(k.files.Cert, k.files.Key)
	if err != nil {
		return nil, fmt.Errorf("load key pair (cert %s, key %s): %w", k.files.Cert, k.files.Key, err)
	}
	return &cert, nil
}

func (k *keyPair) serverCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return k.current(), nil
}

func (k *keyPair) clientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return k.current(), nil
}

// current returns the certificate to present, first reloading it if the files
// are due for a look and have changed. It never fails: the worst case is the
// previous certificate.
func (k *keyPair) current() *tls.Certificate {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := k.now(); now.Sub(k.checked) >= reloadInterval {
		k.checked = now
		k.reload()
	}
	return k.cert
}

// reload is called with k.mu held.
func (k *keyPair) reload() {
	st, err := k.stat()
	if err != nil {
		k.warn(err)
		return
	}
	if st == k.seen {
		return
	}
	// Remember the version before reading it, so a file that stays broken is
	// reported once, and one rewritten after this stat is read again.
	k.seen = st
	cert, err := k.load()
	if err != nil {
		k.warn(err)
		return
	}
	k.cert = cert
	k.log.Info("tls key pair reloaded",
		"cert", k.files.Cert,
		"serial", cert.Leaf.SerialNumber.String(),
		"not_after", cert.Leaf.NotAfter)
}

func (k *keyPair) warn(err error) {
	k.log.Warn("tls key pair reload failed, keeping the previous certificate", "err", err)
}
