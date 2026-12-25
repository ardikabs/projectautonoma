package main

import (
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
	"math/big"
	"net"
	"slices"
	"strings"
	"time"
)

const (
	defaultCATTL       = 730 * 24 * time.Hour // 2 years
	defaultLeafTTL     = 90 * 24 * time.Hour  // 90 days
	defaultRenewBefore = 30 * 24 * time.Hour  // renew when <= 30 days remain
	defaultBackdate    = time.Hour            // tolerate VM clock lag after host sleep

	caCommonName     = "autonoma-ca"
	serverCommonName = "nucleusd"
	clientCommonName = "receptord"
)

// certPair holds a parsed certificate, its matching signer private key, and
// their PEM encodings.
type certPair struct {
	Cert    *x509.Certificate
	Key     crypto.Signer
	CertPEM []byte
	KeyPEM  []byte
}

// hostList is the parsed set of DNS names and IP addresses for server SANs.
type hostList struct {
	DNSNames []string
	IPs      []net.IP
}

func parseHosts(csv string) (hostList, error) {
	if strings.TrimSpace(csv) == "" {
		return hostList{}, errors.New("--server-hosts must list at least one host")
	}
	var out hostList
	seenDNS := make(map[string]struct{})
	seenIP := make(map[string]struct{})
	for _, raw := range strings.Split(csv, ",") {
		h := strings.TrimSpace(raw)
		if h == "" {
			return hostList{}, fmt.Errorf("--server-hosts contains an empty entry in %q", csv)
		}
		if ip := net.ParseIP(h); ip != nil {
			key := ip.String()
			if _, ok := seenIP[key]; !ok {
				seenIP[key] = struct{}{}
				out.IPs = append(out.IPs, ip)
			}
			continue
		}
		lower := strings.ToLower(h)
		if _, ok := seenDNS[lower]; !ok {
			seenDNS[lower] = struct{}{}
			out.DNSNames = append(out.DNSNames, h)
		}
	}
	if len(out.DNSNames) == 0 && len(out.IPs) == 0 {
		return hostList{}, errors.New("--server-hosts must list at least one host")
	}
	return out, nil
}

func randomSerial() (*big.Int, error) {
	// Positive 127-bit random serial number (RFC 5280 requires positive, <= 20 octets).
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("generate serial number: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func encodeECKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal EC private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func generateCA(now time.Time, ttl time.Duration) (*certPair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caCommonName},
		NotBefore:             now.Add(-defaultBackdate),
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
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated CA certificate: %w", err)
	}
	keyPEM, err := encodeECKeyPEM(key)
	if err != nil {
		return nil, err
	}
	return &certPair{
		Cert:    cert,
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  keyPEM,
	}, nil
}

func issueLeaf(ca *certPair, cn string, eku x509.ExtKeyUsage, hosts hostList, now time.Time, ttl time.Duration) (*certPair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key for %s: %w", cn, err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(ttl)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              hosts.DNSNames,
		IPAddresses:           hosts.IPs,
		NotBefore:             now.Add(-defaultBackdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("create leaf certificate for %s: %w", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated leaf certificate for %s: %w", cn, err)
	}
	keyPEM, err := encodeECKeyPEM(key)
	if err != nil {
		return nil, err
	}
	return &certPair{
		Cert:    cert,
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  keyPEM,
	}, nil
}

// parseCA validates an existing CA certificate and private key pair.
func parseCA(certPEM, keyPEM []byte, now time.Time) (*certPair, error) {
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
	if !cert.IsCA {
		return nil, errors.New("certificate is not a CA")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("CA certificate missing KeyUsageCertSign")
	}
	if now.Before(cert.NotBefore) {
		return nil, fmt.Errorf("CA certificate is not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(cert.NotAfter) {
		return nil, fmt.Errorf("CA certificate expired at %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("CA private key does not implement crypto.Signer")
	}
	return &certPair{
		Cert:    cert,
		Key:     signer,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// leafUsable returns true if the leaf cert/key pair matches, verifies against
// caCert for expectedEKU, carries the required identity/SANs, and has strictly
// more than renewBefore remaining.
func leafUsable(certPEM, keyPEM []byte, caCert *x509.Certificate, expectedEKU x509.ExtKeyUsage, hosts hostList, now time.Time, renewBefore time.Duration) bool {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return false
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false
	}
	leaf := pair.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return false
		}
	}
	if leaf.IsCA {
		return false
	}
	if !slices.Contains(leaf.ExtKeyUsage, expectedEKU) {
		return false
	}
	if leaf.NotAfter.Sub(now) <= renewBefore {
		return false
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{expectedEKU},
	}); err != nil {
		return false
	}

	switch expectedEKU {
	case x509.ExtKeyUsageServerAuth:
		return hostsMatch(leaf, hosts)
	case x509.ExtKeyUsageClientAuth:
		return leaf.Subject.CommonName == clientCommonName
	default:
		return false
	}
}

func hostsMatch(cert *x509.Certificate, want hostList) bool {
	if len(cert.DNSNames) != len(want.DNSNames) || len(cert.IPAddresses) != len(want.IPs) {
		return false
	}
	gotDNS := make(map[string]struct{}, len(cert.DNSNames))
	for _, d := range cert.DNSNames {
		gotDNS[strings.ToLower(d)] = struct{}{}
	}
	for _, d := range want.DNSNames {
		if _, ok := gotDNS[strings.ToLower(d)]; !ok {
			return false
		}
	}
	for _, wantIP := range want.IPs {
		found := false
		for _, gotIP := range cert.IPAddresses {
			if gotIP.Equal(wantIP) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
