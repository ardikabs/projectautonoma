package certrot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
)

// ClientConfig configures a CSRClient.
type ClientConfig struct {
	// NodeName identifies the node running this receptord instance. Used in the
	// CSR CommonName ("receptord:<NodeName>").
	NodeName string
	// ServerName is the expected TLS server name for nucleusd.
	ServerName string
	// SignerName is the CSR signerName to request (default DefaultSignerName).
	SignerName string
	// Namespace holds the CA Secret (default DefaultNamespace).
	Namespace string
	// CASecretName is the Secret carrying ca.crt (default DefaultCASecretName).
	CASecretName string
	// CAFile, when set, loads the CA bundle from disk instead of polling
	// Namespace/CASecretName.
	CAFile string
	// LeafTTL is the desired client certificate lifetime (default DefaultLeafTTL).
	LeafTTL time.Duration
	// Logger receives bootstrap and rotation logs (default slog.Default).
	Logger *slog.Logger
	// Now returns the current time for verification and scheduling (default
	// time.Now).
	Now func() time.Time
	// Jitter overrides the rotation jitter source (default crypto/rand).
	Jitter func() float64
}

// CSRClient generates per-node ECDSA P-256 private keys solely in memory,
// obtains client certificates via the Kubernetes certificates.k8s.io/v1 CSR
// API, and rotates them automatically at 70%..80% of lifetime.
type CSRClient struct {
	client kubernetes.Interface
	cfg    ClientConfig

	mu     sync.RWMutex
	caPool *x509.CertPool
	cert   atomic.Pointer[tls.Certificate]
}

// NewCSRClient constructs a CSRClient backed by client and cfg.
func NewCSRClient(client kubernetes.Interface, cfg ClientConfig) *CSRClient {
	if cfg.SignerName == "" {
		cfg.SignerName = DefaultSignerName
	}
	if cfg.Namespace == "" {
		cfg.Namespace = DefaultNamespace
	}
	if cfg.CASecretName == "" {
		cfg.CASecretName = DefaultCASecretName
	}
	if cfg.LeafTTL <= 0 {
		cfg.LeafTTL = DefaultLeafTTL
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Jitter == nil {
		cfg.Jitter = defaultJitter
	}
	return &CSRClient{
		client: client,
		cfg:    cfg,
	}
}

// Bootstrap loads the Autonoma CA bundle (from CAFile or by polling the
// Namespace/CASecretName Secret until published) and completes the initial
// key-generation and CSR issuance handshake, storing the resulting certificate
// in memory.
func (c *CSRClient) Bootstrap(ctx context.Context) error {
	if c.client == nil {
		return errors.New("certrot: client must not be nil")
	}
	if c.cfg.NodeName == "" {
		return errors.New("certrot: NodeName must not be empty")
	}
	if c.cfg.ServerName == "" {
		return errors.New("certrot: ServerName must not be empty")
	}

	pool, err := c.loadCAPool(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.caPool = pool
	c.mu.Unlock()

	if err := c.rotateOnce(ctx); err != nil {
		return fmt.Errorf("certrot: initial client certificate request: %w", err)
	}
	return nil
}

// TLSConfig returns a strict TLS 1.3 client config that verifies the server
// against the loaded CA pool and ServerName, and presents the current rotated
// in-memory client certificate via GetClientCertificate.
func (c *CSRClient) TLSConfig() *tls.Config {
	c.mu.RLock()
	pool := c.caPool
	c.mu.RUnlock()
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: c.cfg.ServerName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert := c.Current()
			if cert == nil {
				return nil, errors.New("certrot: no client certificate available")
			}
			return cert, nil
		},
	}
}

// Current returns the currently active in-memory client certificate, or nil if
// Bootstrap has not yet succeeded.
func (c *CSRClient) Current() *tls.Certificate {
	return c.cert.Load()
}

// Run rotates the in-memory client certificate at 70%..80% of its lifetime
// until ctx is canceled. On failure, the existing valid certificate remains
// active and rotation is retried with exponential backoff.
func (c *CSRClient) Run(ctx context.Context) {
	backoff := initialBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		cur := c.Current()
		if cur != nil && cur.Leaf != nil {
			wait := nextRotationWait(cur.Leaf, c.cfg.Now(), c.cfg.Jitter)
			if !sleepContext(ctx, wait) {
				return
			}
		}

		if err := c.rotateOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			c.cfg.Logger.Warn("client tls certificate rotation failed, keeping previous certificate",
				"node", c.cfg.NodeName, "err", err, "backoff", backoff)
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff, maxBackoff)
			continue
		}
		backoff = initialBackoff

		if next := c.Current(); next != nil && next.Leaf != nil {
			if nextRotationWait(next.Leaf, c.cfg.Now(), c.cfg.Jitter) == 0 {
				if !sleepContext(ctx, rotationMinCooldown) {
					return
				}
			}
		}
	}
}

func (c *CSRClient) loadCAPool(ctx context.Context) (*x509.CertPool, error) {
	if c.cfg.CAFile != "" {
		pemBytes, err := os.ReadFile(c.cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("certrot: read CA file %s: %w", c.cfg.CAFile, err)
		}
		return parseCAPool(pemBytes, c.cfg.CAFile)
	}

	backoff := initialBackoff
	for {
		sec, err := c.client.CoreV1().Secrets(c.cfg.Namespace).Get(ctx, c.cfg.CASecretName, metav1.GetOptions{})
		if err == nil {
			caPEM := sec.Data[DefaultCAFilename]
			if len(caPEM) > 0 {
				pool, parseErr := parseCAPool(caPEM, c.cfg.Namespace+"/"+c.cfg.CASecretName)
				if parseErr == nil {
					return pool, nil
				}
				c.cfg.Logger.Warn("CA secret contains invalid PEM, retrying",
					"secret", c.cfg.Namespace+"/"+c.cfg.CASecretName, "err", parseErr)
			}
		} else if !apierrors.IsNotFound(err) {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("certrot: wait for CA secret %s/%s: %w", c.cfg.Namespace, c.cfg.CASecretName, ctx.Err())
			}
			c.cfg.Logger.Warn("failed to fetch CA secret, retrying",
				"secret", c.cfg.Namespace+"/"+c.cfg.CASecretName, "err", err)
		}

		if !sleepContext(ctx, backoff) {
			return nil, fmt.Errorf("certrot: wait for CA secret %s/%s: %w", c.cfg.Namespace, c.cfg.CASecretName, ctx.Err())
		}
		backoff = nextBackoff(backoff, 5*time.Second)
	}
}

func (c *CSRClient) rotateOnce(ctx context.Context) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate client key: %w", err)
	}
	csrTmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: ClientCNPrefix + c.cfg.NodeName},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, key)
	if err != nil {
		return fmt.Errorf("create PKCS#10 CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	var expirationSeconds *int32
	if c.cfg.LeafTTL >= MinCSRTTL {
		secs := int32(c.cfg.LeafTTL / time.Second)
		expirationSeconds = &secs
	}

	csrName := generateCSRName(c.cfg.NodeName)
	csr := &certificatesv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name: csrName,
		},
		Spec: certificatesv1.CertificateSigningRequestSpec{
			Request:           csrPEM,
			SignerName:        c.cfg.SignerName,
			Usages:            []certificatesv1.KeyUsage{certificatesv1.UsageDigitalSignature, certificatesv1.UsageClientAuth},
			ExpirationSeconds: expirationSeconds,
		},
	}

	created, err := c.client.CertificatesV1().CertificateSigningRequests().Create(ctx, csr, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create CSR %s: %w", csrName, err)
	}

	certPEM, err := c.waitForCSRCertificate(ctx, created.Name)
	if err != nil {
		return err
	}

	tlsCert, err := c.verifyIssuedClientCert(certPEM, key)
	if err != nil {
		return err
	}
	c.cert.Store(tlsCert)
	c.cfg.Logger.Info("client tls certificate rotated",
		"node", c.cfg.NodeName,
		"csr", created.Name,
		"serial", tlsCert.Leaf.SerialNumber.String(),
		"not_after", tlsCert.Leaf.NotAfter.UTC())
	return nil
}

func (c *CSRClient) waitForCSRCertificate(ctx context.Context, name string) ([]byte, error) {
	waitCtx, cancel := context.WithTimeout(ctx, csrWaitTimeout)
	defer cancel()

	csrAPI := c.client.CertificatesV1().CertificateSigningRequests()
	selector := fields.OneTermEqualSelector("metadata.name", name).String()
	backoff := initialBackoff

	for {
		watcher, err := csrAPI.Watch(waitCtx, metav1.ListOptions{FieldSelector: selector})
		if err != nil {
			if waitCtx.Err() != nil {
				return nil, fmt.Errorf("wait for CSR %s: %w", name, waitCtx.Err())
			}
			if !sleepContext(waitCtx, backoff) {
				return nil, fmt.Errorf("wait for CSR %s: %w", name, waitCtx.Err())
			}
			backoff = nextBackoff(backoff, 5*time.Second)
			continue
		}

		// Get after starting Watch so an issuance completed right after Create
		// is never missed.
		csr, err := csrAPI.Get(waitCtx, name, metav1.GetOptions{})
		if err == nil {
			if certPEM, done, evalErr := evaluateCSRStatus(csr); done {
				watcher.Stop()
				return certPEM, evalErr
			}
		}

		certPEM, done, evalErr := watchCSRUntilDone(waitCtx, watcher, name)
		watcher.Stop()
		if done {
			return certPEM, evalErr
		}
		if !sleepContext(waitCtx, backoff) {
			return nil, fmt.Errorf("wait for CSR %s: %w", name, waitCtx.Err())
		}
		backoff = nextBackoff(backoff, 5*time.Second)
	}
}

func watchCSRUntilDone(ctx context.Context, watcher watch.Interface, name string) ([]byte, bool, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, true, fmt.Errorf("wait for CSR %s: %w", name, ctx.Err())
		case ev, ok := <-watcher.ResultChan():
			if !ok {
				return nil, false, nil
			}
			switch ev.Type {
			case watch.Added, watch.Modified:
				obj, ok := ev.Object.(*certificatesv1.CertificateSigningRequest)
				if !ok || obj.Name != name {
					continue
				}
				if certPEM, done, evalErr := evaluateCSRStatus(obj); done {
					return certPEM, true, evalErr
				}
			case watch.Error:
				return nil, false, nil
			}
		}
	}
}

func evaluateCSRStatus(csr *certificatesv1.CertificateSigningRequest) ([]byte, bool, error) {
	if len(csr.Status.Certificate) > 0 {
		return csr.Status.Certificate, true, nil
	}
	for _, cond := range csr.Status.Conditions {
		if cond.Status != corev1.ConditionTrue {
			continue
		}
		if cond.Type == certificatesv1.CertificateDenied {
			return nil, true, fmt.Errorf("CSR %s denied (%s): %s", csr.Name, cond.Reason, cond.Message)
		}
		if cond.Type == certificatesv1.CertificateFailed {
			return nil, true, fmt.Errorf("CSR %s failed (%s): %s", csr.Name, cond.Reason, cond.Message)
		}
	}
	return nil, false, nil
}

func (c *CSRClient) verifyIssuedClientCert(certPEM []byte, key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("issued certificate is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse issued client certificate: %w", err)
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, errors.New("issued client certificate public key does not match generated key")
	}

	c.mu.RLock()
	pool := c.caPool
	c.mu.RUnlock()
	if pool != nil {
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:       pool,
			CurrentTime: c.cfg.Now(),
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			return nil, fmt.Errorf("verify issued client certificate against CA: %w", err)
		}
	}
	return &tls.Certificate{
		Certificate: [][]byte{block.Bytes},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

func parseCAPool(pemBytes []byte, source string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("certrot: %s holds no PEM certificate", source)
	}
	return pool, nil
}

func generateCSRName(nodeName string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("receptord-%s-%s", sanitizeDNSLabel(nodeName), hex.EncodeToString(b[:]))
}

func sanitizeDNSLabel(s string) string {
	lower := strings.ToLower(s)
	var out strings.Builder
	prevDash := false
	for i := 0; i < len(lower); i++ {
		ch := lower[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			out.WriteByte(ch)
			prevDash = false
		} else if !prevDash && out.Len() > 0 {
			out.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(out.String(), "-")
	if len(res) > 40 {
		res = strings.Trim(res[:40], "-")
	}
	if res == "" {
		return "node"
	}
	return res
}
