package certrot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const caCommonName = "autonoma-ca"

var caSecretLabels = map[string]string{
	"app.kubernetes.io/part-of":    "autonoma",
	"app.kubernetes.io/managed-by": "nucleusd",
}

// CA holds the Autonoma root certificate, its ECDSA P-256 private key, and the
// PEM-encoded public certificate.
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
}

// LoadOrCreateCA loads an existing valid, unexpired CA from dataDir/ca.crt and
// dataDir/ca.key, or generates a new ECDSA P-256 CA and persists it atomically.
// The private key is written with mode 0600 before the public certificate
// (mode 0644) and never leaves dataDir.
func LoadOrCreateCA(dataDir string, ttl time.Duration, now func() time.Time) (*CA, error) {
	if dataDir == "" {
		return nil, errors.New("certrot: CA data directory must not be empty")
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("certrot: CA TTL must be positive, got %s", ttl)
	}
	if now == nil {
		now = time.Now
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("certrot: create CA directory %s: %w", dataDir, err)
	}

	certPath := filepath.Join(dataDir, DefaultCAFilename)
	keyPath := filepath.Join(dataDir, DefaultCAKeyFilename)

	if ca, ok, err := tryLoadCA(certPath, keyPath, now()); err != nil {
		return nil, err
	} else if ok {
		return ca, nil
	}

	ca, keyPEM, err := generateCA(now(), ttl)
	if err != nil {
		return nil, err
	}

	// Write the private key atomically before the certificate so a crash never
	// leaves a ca.crt without its matching ca.key.
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("certrot: write CA key: %w", err)
	}
	if err := writeFileAtomic(certPath, ca.CertPEM, 0o644); err != nil {
		return nil, fmt.Errorf("certrot: write CA certificate: %w", err)
	}
	return ca, nil
}

// tryLoadCA attempts to read and validate an existing CA pair. Missing,
// corrupt, mismatched, or expired files return (nil, false, nil) so the caller
// regenerates the CA. Other I/O errors (such as permission denied) are returned.
func tryLoadCA(certPath, keyPath string, now time.Time) (*CA, bool, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("certrot: read CA certificate %s: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("certrot: read CA key %s: %w", keyPath, err)
	}
	ca, err := parseCA(certPEM, keyPEM, now)
	if err != nil {
		return nil, false, nil
	}
	return ca, true, nil
}

func parseCA(certPEM, keyPEM []byte, now time.Time) (*CA, error) {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, errors.New("empty CA certificate or key")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA key pair: %w", err)
	}
	cert := pair.Leaf
	if cert == nil {
		cert, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse CA certificate: %w", err)
		}
	}
	ecKey, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("CA private key is %T, want *ecdsa.PrivateKey", pair.PrivateKey)
	}
	if !cert.IsCA {
		return nil, errors.New("certificate is not a CA")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("CA certificate missing KeyUsageCertSign")
	}
	if !ecKey.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("CA private key does not match certificate public key")
	}
	if now.Before(cert.NotBefore) {
		return nil, fmt.Errorf("CA certificate is not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(cert.NotAfter) {
		return nil, fmt.Errorf("CA certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return &CA{
		Cert:    cert,
		Key:     ecKey,
		CertPEM: append([]byte(nil), certPEM...),
	}, nil
}

func generateCA(now time.Time, ttl time.Duration) (*CA, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("certrot: generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName},
		NotBefore:             now.Add(-effectiveBackdate(ttl)),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("certrot: create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("certrot: parse generated CA certificate: %w", err)
	}
	keyPEM, err := encodeECKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return &CA{
		Cert:    cert,
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, keyPEM, nil
}

// PublishCASecret idempotently creates or updates an Opaque Secret containing
// only the public CA certificate under key ca.crt.
func PublishCASecret(ctx context.Context, client kubernetes.Interface, namespace, secretName string, caPEM []byte) error {
	if client == nil {
		return errors.New("certrot: kubernetes client must not be nil")
	}
	if namespace == "" || secretName == "" {
		return errors.New("certrot: namespace and secretName must not be empty")
	}
	if len(caPEM) == 0 {
		return errors.New("certrot: caPEM must not be empty")
	}

	secrets := client.CoreV1().Secrets(namespace)
	data := map[string][]byte{
		DefaultCAFilename: append([]byte(nil), caPEM...),
	}

	for attempt := 0; attempt < 3; attempt++ {
		existing, err := secrets.Get(ctx, secretName, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("certrot: get secret %s/%s: %w", namespace, secretName, err)
			}
			sec := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      secretName,
					Namespace: namespace,
					Labels:    mergeLabels(nil, caSecretLabels),
				},
				Type: corev1.SecretTypeOpaque,
				Data: data,
			}
			if _, err = secrets.Create(ctx, sec, metav1.CreateOptions{}); err == nil {
				return nil
			}
			if apierrors.IsAlreadyExists(err) {
				continue
			}
			return fmt.Errorf("certrot: create secret %s/%s: %w", namespace, secretName, err)
		}

		if existing.Type != "" && existing.Type != corev1.SecretTypeOpaque {
			return fmt.Errorf("certrot: secret %s/%s has type %q, want %q", namespace, secretName, existing.Type, corev1.SecretTypeOpaque)
		}
		if len(existing.Data) == 1 && bytes.Equal(existing.Data[DefaultCAFilename], caPEM) && hasLabels(existing.Labels, caSecretLabels) {
			return nil
		}

		updated := existing.DeepCopy()
		updated.Type = corev1.SecretTypeOpaque
		updated.Labels = mergeLabels(updated.Labels, caSecretLabels)
		updated.Data = data
		if _, err := secrets.Update(ctx, updated, metav1.UpdateOptions{}); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return fmt.Errorf("certrot: update secret %s/%s: %w", namespace, secretName, err)
		}
		return nil
	}
	return fmt.Errorf("certrot: failed to publish secret %s/%s after retries due to conflicts", namespace, secretName)
}

// Pool returns a new x509.CertPool trusting only this CA certificate.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	if ca != nil && ca.Cert != nil {
		pool.AddCert(ca.Cert)
	}
	return pool
}

// SignServer generates a fresh ECDSA P-256 key pair and signs an
// ExtKeyUsageServerAuth leaf certificate covering the supplied DNS names and IP
// addresses, clamped to the CA's NotAfter.
func (ca *CA) SignServer(hosts []string, ttl time.Duration, now time.Time) (*tls.Certificate, error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, errors.New("certrot: CA is not initialized")
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("certrot: server leaf TTL must be positive, got %s", ttl)
	}
	dnsNames, ips, err := parseHosts(hosts)
	if err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("certrot: generate server key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-effectiveBackdate(ttl))
	notAfter := now.Add(ttl)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, fmt.Errorf("certrot: CA expired at %s, cannot sign server certificate", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}

	cn := ""
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else {
		cn = ips[0].String()
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("certrot: create server certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certrot: parse server certificate: %w", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        cert,
	}, nil
}

// SignClientCSR validates a DER-encoded PKCS#10 CSR signature and signs an
// ExtKeyUsageClientAuth leaf certificate using the CSR's Subject and public
// key. Any SANs or extensions requested by the CSR are ignored. NotAfter is
// clamped to the CA's NotAfter. Returns the PEM-encoded certificate.
func (ca *CA) SignClientCSR(csrDER []byte, ttl time.Duration, now time.Time) ([]byte, error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, errors.New("certrot: CA is not initialized")
	}
	if len(csrDER) == 0 {
		return nil, errors.New("certrot: CSR DER must not be empty")
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("certrot: client leaf TTL must be positive, got %s", ttl)
	}

	req, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("certrot: parse CSR: %w", err)
	}
	if err := req.CheckSignature(); err != nil {
		return nil, fmt.Errorf("certrot: invalid CSR signature: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(req.PublicKey)
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-effectiveBackdate(ttl))
	notAfter := now.Add(ttl)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, fmt.Errorf("certrot: CA expired at %s, cannot sign client certificate", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               req.Subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, req.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("certrot: create client certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func parseHosts(hosts []string) ([]string, []net.IP, error) {
	if len(hosts) == 0 {
		return nil, nil, errors.New("certrot: server hosts must not be empty")
	}
	var dnsNames []string
	var ips []net.IP
	seenDNS := make(map[string]struct{})
	seenIP := make(map[string]struct{})
	for _, raw := range hosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			return nil, nil, errors.New("certrot: server hosts contains an empty entry")
		}
		if ip := net.ParseIP(h); ip != nil {
			key := ip.String()
			if _, ok := seenIP[key]; !ok {
				seenIP[key] = struct{}{}
				ips = append(ips, ip)
			}
			continue
		}
		lower := strings.ToLower(h)
		if _, ok := seenDNS[lower]; !ok {
			seenDNS[lower] = struct{}{}
			dnsNames = append(dnsNames, h)
		}
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		return nil, nil, errors.New("certrot: server hosts must contain at least one host")
	}
	return dnsNames, ips, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("certrot: generate serial number: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("certrot: marshal public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func encodeECKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("certrot: marshal EC private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".certrot-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func mergeLabels(existing, required map[string]string) map[string]string {
	out := make(map[string]string, len(existing)+len(required))
	maps.Copy(out, existing)
	maps.Copy(out, required)
	return out
}

func hasLabels(existing, required map[string]string) bool {
	for k, v := range required {
		if existing[k] != v {
			return false
		}
	}
	return true
}
