// Package tlstest builds throwaway certificate authorities and certificates
// for tests of code that uses internal/tlsconf.
//
// It is test support only. Production code must not import it: a CA whose key
// lives in the process, with certificates that expire after a day, is not a
// PKI. TestNotImportedByProductionCode fails the build of this repository if a
// non-test file does.
package tlstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ardikabs/projectautonoma/internal/tlsconf"
)

const (
	// ServerDNS is the name the leaves of a PKI's server certificate carry.
	ServerDNS = "nucleusd.autonoma-system.svc"
	// ClientDNS is the name the leaves of a PKI's client certificate carry.
	ClientDNS = "receptord.autonoma-system.svc"

	// ServerSerial and ClientSerial are the serial numbers of the PKI's leaves,
	// so a test can tell which certificate a peer presented.
	ServerSerial int64 = 100
	ClientSerial int64 = 200
)

// CA is a throwaway certificate authority held in memory.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	PEM  []byte // the CA certificate, as a trust anchor file holds it
}

// NewCA creates a CA with the given common name, valid for a day. Call it twice
// for a second, unrelated CA.
func NewCA(t testing.TB, cn string) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return &CA{
		Cert: cert,
		Key:  key,
		PEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

// Issue signs a leaf for the given usage, with the given serial number and DNS
// names (the first is also the common name), and returns the certificate and
// key as PEM.
func (ca *CA) Issue(t testing.TB, usage x509.ExtKeyUsage, serial int64, dns ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	if len(dns) == 0 {
		t.Fatal("tlstest: a leaf needs at least one DNS name")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dns[0]},
		DNSNames:     dns,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// IssueServer signs a server leaf (ExtKeyUsage serverAuth) for the DNS names.
func (ca *CA) IssueServer(t testing.TB, serial int64, dns ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	return ca.Issue(t, x509.ExtKeyUsageServerAuth, serial, dns...)
}

// IssueClient signs a client leaf (ExtKeyUsage clientAuth) for the DNS names.
func (ca *CA) IssueClient(t testing.TB, serial int64, dns ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	return ca.Issue(t, x509.ExtKeyUsageClientAuth, serial, dns...)
}

// WriteFiles writes the CA, certificate and key into a fresh t.TempDir and
// returns their paths.
func WriteFiles(t testing.TB, caPEM, certPEM, keyPEM []byte) tlsconf.Files {
	t.Helper()
	dir := t.TempDir()
	f := tlsconf.Files{
		CA:   filepath.Join(dir, "ca.crt"),
		Cert: filepath.Join(dir, "tls.crt"),
		Key:  filepath.Join(dir, "tls.key"),
	}
	writeFile(t, f.CA, caPEM)
	RewriteKeyPair(t, f, certPEM, keyPEM, 0)
	return f
}

// RewriteKeyPair replaces the certificate and key files and stamps both with a
// modification time that is unique per generation, so a rewrite is seen as a
// change even on filesystems with coarse timestamps.
func RewriteKeyPair(t testing.TB, f tlsconf.Files, certPEM, keyPEM []byte, generation int) {
	t.Helper()
	mod := time.Unix(1_700_000_000+int64(generation)*60, 0)
	for path, data := range map[string][]byte{f.Cert: certPEM, f.Key: keyPEM} {
		writeFile(t, path, data)
		if err := os.Chtimes(path, mod, mod); err != nil {
			t.Fatalf("chtimes %s: %v", path, err)
		}
	}
}

func writeFile(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// PKI is a CA with one server leaf (ServerDNS, ServerSerial) and one client
// leaf (ClientDNS, ClientSerial), each written to its own directory together
// with the CA file.
type PKI struct {
	CA     *CA
	Server tlsconf.Files
	Client tlsconf.Files
}

// NewPKI creates a CA named "autonoma-ca" and the two leaves.
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	ca := NewCA(t, "autonoma-ca")
	sc, sk := ca.IssueServer(t, ServerSerial, ServerDNS)
	cc, ck := ca.IssueClient(t, ClientSerial, ClientDNS)
	return &PKI{
		CA:     ca,
		Server: WriteFiles(t, ca.PEM, sc, sk),
		Client: WriteFiles(t, ca.PEM, cc, ck),
	}
}

// ClientFromOtherCA returns files for a client that trusts this PKI's CA for
// the server's certificate but presents a client certificate signed by a second,
// unrelated CA.
func (p *PKI) ClientFromOtherCA(t testing.TB) tlsconf.Files {
	t.Helper()
	other := NewCA(t, "unrelated-ca")
	cc, ck := other.IssueClient(t, ClientSerial+1, ClientDNS)
	return WriteFiles(t, p.CA.PEM, cc, ck)
}
