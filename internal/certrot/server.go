package certrot

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"
)

// ServerRotator manages an in-memory server TLS certificate signed by CA and
// automatically rotates it at 70%..80% of its lifetime.
type ServerRotator struct {
	ca      *CA
	hosts   []string
	leafTTL time.Duration
	now     func() time.Time
	jitter  func() float64
	logger  *slog.Logger

	cert atomic.Pointer[tls.Certificate]
}

// NewServerRotator constructs a ServerRotator and immediately signs an initial
// in-memory server certificate covering hosts.
func NewServerRotator(ca *CA, hosts []string, leafTTL time.Duration, opts ...Option) (*ServerRotator, error) {
	if ca == nil {
		return nil, errors.New("certrot: CA must not be nil")
	}
	o := defaultOptions(opts)
	s := &ServerRotator{
		ca:      ca,
		hosts:   append([]string(nil), hosts...),
		leafTTL: leafTTL,
		now:     o.now,
		jitter:  o.jitter,
		logger:  o.logger,
	}
	initial, err := s.ca.SignServer(s.hosts, s.leafTTL, s.now())
	if err != nil {
		return nil, err
	}
	s.cert.Store(initial)
	return s, nil
}

// TLSConfig returns a strict TLS 1.3 server config that requires and verifies
// client certificates against the CA and serves the current rotated server
// certificate via GetCertificate.
func (s *ServerRotator) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  s.ca.Pool(),
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.Current(), nil
		},
	}
}

// Current returns the currently active in-memory server certificate.
func (s *ServerRotator) Current() *tls.Certificate {
	return s.cert.Load()
}

// Run rotates the in-memory server certificate at 70%..80% of its lifetime
// until ctx is canceled. Rotation failures keep the previous certificate active
// and retry with exponential backoff.
func (s *ServerRotator) Run(ctx context.Context) {
	backoff := initialBackoff
	for {
		cur := s.Current()
		wait := nextRotationWait(cur.Leaf, s.now(), s.jitter)
		if !sleepContext(ctx, wait) {
			return
		}

		next, err := s.ca.SignServer(s.hosts, s.leafTTL, s.now())
		if err != nil {
			s.logger.Warn("server tls certificate rotation failed, keeping previous certificate",
				"err", err, "backoff", backoff)
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff, maxBackoff)
			continue
		}
		s.cert.Store(next)
		backoff = initialBackoff
		s.logger.Info("server tls certificate rotated",
			"serial", next.Leaf.SerialNumber.String(),
			"not_after", next.Leaf.NotAfter.UTC())

		// Guard against a tight spin if the CA is nearly expired so the newly
		// issued cert's deadline is already at or before now.
		if nextRotationWait(next.Leaf, s.now(), s.jitter) == 0 {
			if !sleepContext(ctx, rotationMinCooldown) {
				return
			}
		}
	}
}
