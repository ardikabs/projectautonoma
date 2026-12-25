// Package certrot implements kubelet-style automatic mTLS certificate
// rotation for Project Autonoma using the Kubernetes certificates.k8s.io/v1 CSR
// API.
//
// nucleusd manages the Autonoma CA on its persistent disk (the CA private key
// never leaves that directory), publishes only the public CA certificate in a
// Secret, serves an auto-rotating server certificate in memory, and acts as the
// custom CSR approver/signer for DefaultSignerName. Each receptord generates a
// per-node ECDSA P-256 private key in memory, submits a CSR, and rotates at
// ~75% of the leaf lifetime with jitter.
package certrot

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"log/slog"
	"time"
)

const (
	// DefaultSignerName is the certificates.k8s.io/v1 signerName served by
	// nucleusd for receptord client certificates.
	DefaultSignerName = "autonoma.dev/receptord-client"

	// DefaultAllowedUsername is the ServiceAccount username permitted to
	// request receptord client certificates from nucleusd.
	DefaultAllowedUsername = "system:serviceaccount:autonoma-system:receptord"

	// DefaultCASecretName is the Secret name in which nucleusd publishes the
	// public CA certificate (key ca.crt only).
	DefaultCASecretName = "autonoma-ca"

	// DefaultNamespace is the default Autonoma control-plane namespace.
	DefaultNamespace = "autonoma-system"

	// DefaultCATTL is the default lifetime of a newly generated CA certificate.
	DefaultCATTL = 2 * 365 * 24 * time.Hour

	// DefaultLeafTTL is the default lifetime of server and client leaf certs.
	DefaultLeafTTL = 24 * time.Hour

	// Backdate is how far NotBefore is shifted into the past to tolerate minor
	// clock skew (e.g. VM clock lag after host sleep).
	Backdate = time.Hour

	// RotationFraction is the target fraction of leaf lifetime elapsed before
	// rotating a certificate.
	RotationFraction = 0.75

	// RotationJitter is the symmetric jitter amplitude applied around
	// RotationFraction (yielding a [0.70, 0.80] rotation window).
	RotationJitter = 0.05

	// MinCSRTTL is the minimum lifetime enforced when honoring a CSR's
	// spec.expirationSeconds.
	MinCSRTTL = 10 * time.Minute

	// DefaultCAFilename is the CA certificate filename and Secret data key.
	DefaultCAFilename = "ca.crt"

	// DefaultCAKeyFilename is the CA private key filename on nucleusd's disk.
	DefaultCAKeyFilename = "ca.key"

	// ClientCNPrefix is the required CommonName prefix for receptord client
	// certificates; the node name immediately follows it.
	ClientCNPrefix = "receptord:"

	// NodeNameExtraKey is the CSR spec.extra key populated by Kubernetes
	// authentication with the requester's node name when available.
	NodeNameExtraKey = "authentication.kubernetes.io/node-name"
)

// DefaultServerHosts lists the default DNS SANs embedded in nucleusd's server
// certificate. Callers should treat this slice as read-only.
var DefaultServerHosts = []string{
	"nucleusd",
	"nucleusd.autonoma-system",
	"nucleusd.autonoma-system.svc",
	"nucleusd.autonoma-system.svc.cluster.local",
}

const (
	initialBackoff      = 200 * time.Millisecond
	maxBackoff          = 30 * time.Second
	rotationMinCooldown = 50 * time.Millisecond
	csrWaitTimeout      = 2 * time.Minute
)

// Option configures optional dependencies (clock, jitter, logger) for
// ServerRotator.
type Option func(*options)

type options struct {
	now    func() time.Time
	jitter func() float64
	logger *slog.Logger
}

// WithClock overrides the clock used for signing and rotation scheduling
// (default time.Now).
func WithClock(now func() time.Time) Option {
	return func(o *options) {
		if now != nil {
			o.now = now
		}
	}
}

// WithJitter overrides the rotation jitter source (default crypto/rand).
// The function should return a value in [-1, 1]; values outside that range are
// clamped. The result scales RotationJitter around RotationFraction.
func WithJitter(jitter func() float64) Option {
	return func(o *options) {
		if jitter != nil {
			o.jitter = jitter
		}
	}
}

// WithLogger overrides the logger used for rotation events (default
// slog.Default).
func WithLogger(l *slog.Logger) Option {
	return func(o *options) {
		if l != nil {
			o.logger = l
		}
	}
}

func defaultOptions(opts []Option) options {
	o := options{
		now:    time.Now,
		jitter: defaultJitter,
		logger: slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// defaultJitter returns a cryptographically random float64 in [-1, 1].
func defaultJitter() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	// Map 53 random bits into [0, 1), then scale to [-1, 1).
	u := float64(binary.LittleEndian.Uint64(b[:])>>11) / (1 << 53)
	return u*2 - 1
}

// effectiveBackdate returns Backdate for standard lifetimes (>= 10*Backdate)
// and scales down proportionally for short test TTLs so NotBefore stays behind
// now without pushing the 75% rotation deadline into the past.
func effectiveBackdate(ttl time.Duration) time.Duration {
	if ttl >= 10*Backdate {
		return Backdate
	}
	return ttl / 10
}

// nextRotationWait computes how long to wait from now before rotating leaf,
// targeting RotationFraction ± RotationJitter of [NotBefore, NotAfter].
func nextRotationWait(leaf *x509.Certificate, now time.Time, jitter func() float64) time.Duration {
	if leaf == nil {
		return 0
	}
	if jitter == nil {
		jitter = defaultJitter
	}
	j := jitter()
	if j < -1 {
		j = -1
	} else if j > 1 {
		j = 1
	}
	fraction := RotationFraction + j*RotationJitter
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	if lifetime <= 0 {
		return 0
	}
	deadline := leaf.NotBefore.Add(time.Duration(float64(lifetime) * fraction))
	wait := deadline.Sub(now)
	if wait < 0 {
		return 0
	}
	return wait
}

func nextBackoff(current, max time.Duration) time.Duration {
	next := current * 2
	if next <= 0 || next > max {
		return max
	}
	return next
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
