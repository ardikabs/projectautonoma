package certrot_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8testing "k8s.io/client-go/testing"

	"github.com/ardikabs/projectautonoma/internal/certrot"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newAdmittingClientset(username, nodeName string) (*fake.Clientset, <-chan struct{}) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("create", "certificatesigningrequests", func(action k8testing.Action) (bool, runtime.Object, error) {
		ca, ok := action.(k8testing.CreateAction)
		if !ok {
			return false, nil, nil
		}
		csr, ok := ca.GetObject().(*certificatesv1.CertificateSigningRequest)
		if !ok {
			return false, nil, nil
		}
		if csr.Spec.Username == "" && username != "" {
			csr.Spec.Username = username
		}
		if len(csr.Spec.Extra) == 0 && nodeName != "" {
			csr.Spec.Extra = map[string]certificatesv1.ExtraValue{
				certrot.NodeNameExtraKey: {nodeName},
			}
		}
		return false, nil, nil
	})

	watching := make(chan struct{})
	var once sync.Once
	cs.PrependWatchReactor("certificatesigningrequests", func(k8testing.Action) (bool, watch.Interface, error) {
		once.Do(func() { close(watching) })
		return false, nil, nil
	})
	return cs, watching
}

func waitForSignal(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

type handshakeResult struct {
	serverSerial *big.Int
	clientSerial *big.Int
	clientCN     string
	tlsVersion   uint16
}

func runMTLSHandshake(t *testing.T, srvCfg, cliCfg *tls.Config) handshakeResult {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	type srvOut struct {
		err    error
		serial *big.Int
		cn     string
	}
	srvCh := make(chan srvOut, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvCh <- srvOut{err: err}
			return
		}
		defer raw.Close()
		conn := raw.(*tls.Conn)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := conn.Handshake(); err != nil {
			srvCh <- srvOut{err: err}
			return
		}
		st := conn.ConnectionState()
		var out srvOut
		if len(st.PeerCertificates) > 0 {
			out.serial = st.PeerCertificates[0].SerialNumber
			out.cn = st.PeerCertificates[0].Subject.CommonName
		}
		// Write one byte so TLS 1.3 server-side client-cert verification
		// completes before the client closes the connection.
		_, out.err = conn.Write([]byte{1})
		srvCh <- out
	}()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatalf("client read after handshake: %v", err)
	}

	cst := conn.ConnectionState()
	var res handshakeResult
	res.tlsVersion = cst.Version
	if len(cst.PeerCertificates) > 0 {
		res.serverSerial = cst.PeerCertificates[0].SerialNumber
	}

	select {
	case s := <-srvCh:
		if s.err != nil {
			t.Fatalf("server handshake failed: %v", s.err)
		}
		res.clientSerial = s.serial
		res.clientCN = s.cn
	case <-time.After(5 * time.Second):
		t.Fatal("server handshake did not finish")
	}
	return res
}

func makeCSRPEM(t *testing.T, cn string, mutate func(*x509.CertificateRequest)) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestLoadOrCreateCAPersistsAndPublishesSecret(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return base }

	ca1, err := certrot.LoadOrCreateCA(dir, certrot.DefaultCATTL, clock)
	if err != nil {
		t.Fatalf("LoadOrCreateCA (create): %v", err)
	}
	if !ca1.Cert.IsCA || !ca1.Cert.MaxPathLenZero {
		t.Fatalf("CA basic constraints = IsCA:%v MaxPathLenZero:%v, want true/true", ca1.Cert.IsCA, ca1.Cert.MaxPathLenZero)
	}
	if ca1.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("CA missing KeyUsageCertSign")
	}
	if !ca1.Cert.NotBefore.Equal(base.Add(-certrot.Backdate)) {
		t.Errorf("NotBefore = %v, want %v", ca1.Cert.NotBefore, base.Add(-certrot.Backdate))
	}
	if !ca1.Cert.NotAfter.Equal(base.Add(certrot.DefaultCATTL)) {
		t.Errorf("NotAfter = %v, want %v", ca1.Cert.NotAfter, base.Add(certrot.DefaultCATTL))
	}

	keyInfo, err := os.Stat(filepath.Join(dir, certrot.DefaultCAKeyFilename))
	if err != nil {
		t.Fatalf("stat ca.key: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("ca.key mode = %o, want 0600", perm)
	}
	certInfo, err := os.Stat(filepath.Join(dir, certrot.DefaultCAFilename))
	if err != nil {
		t.Fatalf("stat ca.crt: %v", err)
	}
	if perm := certInfo.Mode().Perm(); perm != 0o644 {
		t.Errorf("ca.crt mode = %o, want 0644", perm)
	}

	ca2, err := certrot.LoadOrCreateCA(dir, certrot.DefaultCATTL, clock)
	if err != nil {
		t.Fatalf("LoadOrCreateCA (reload): %v", err)
	}
	if ca1.Cert.SerialNumber.Cmp(ca2.Cert.SerialNumber) != 0 {
		t.Errorf("reloaded CA serial %s != original %s", ca2.Cert.SerialNumber, ca1.Cert.SerialNumber)
	}
	if !bytes.Equal(ca1.CertPEM, ca2.CertPEM) {
		t.Error("reloaded CA PEM differs from original")
	}
	if !ca1.Key.Equal(ca2.Key) {
		t.Error("reloaded CA private key differs from original")
	}

	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	if err := certrot.PublishCASecret(ctx, cs, certrot.DefaultNamespace, certrot.DefaultCASecretName, ca1.CertPEM); err != nil {
		t.Fatalf("PublishCASecret (create): %v", err)
	}
	// Second call must be idempotent.
	if err := certrot.PublishCASecret(ctx, cs, certrot.DefaultNamespace, certrot.DefaultCASecretName, ca1.CertPEM); err != nil {
		t.Fatalf("PublishCASecret (update): %v", err)
	}

	sec, err := cs.CoreV1().Secrets(certrot.DefaultNamespace).Get(ctx, certrot.DefaultCASecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get CA secret: %v", err)
	}
	if sec.Type != corev1.SecretTypeOpaque {
		t.Errorf("secret type = %q, want %q", sec.Type, corev1.SecretTypeOpaque)
	}
	if len(sec.Data) != 1 {
		t.Fatalf("secret data has %d keys, want 1 (ca.crt only)", len(sec.Data))
	}
	if !bytes.Equal(sec.Data[certrot.DefaultCAFilename], ca1.CertPEM) {
		t.Error("secret ca.crt does not match CA PEM")
	}
	if _, leaked := sec.Data[certrot.DefaultCAKeyFilename]; leaked {
		t.Fatal("CA private key leaked into Secret!")
	}
}

func TestCSRSignerAndClientEndToEndMTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ca, err := certrot.LoadOrCreateCA(t.TempDir(), certrot.DefaultCATTL, time.Now)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	cs, watching := newAdmittingClientset(certrot.DefaultAllowedUsername, "worker-1")
	if err := certrot.PublishCASecret(ctx, cs, certrot.DefaultNamespace, certrot.DefaultCASecretName, ca.CertPEM); err != nil {
		t.Fatalf("PublishCASecret: %v", err)
	}

	signer := certrot.NewCSRSigner(cs, ca, certrot.SignerConfig{
		SignerName:      certrot.DefaultSignerName,
		AllowedUsername: certrot.DefaultAllowedUsername,
		LeafTTL:         certrot.DefaultLeafTTL,
		Logger:          discardLogger(),
	})
	signerDone := make(chan error, 1)
	go func() { signerDone <- signer.Run(ctx) }()
	waitForSignal(t, watching, "CSRSigner watch registration")

	srvRot, err := certrot.NewServerRotator(ca, certrot.DefaultServerHosts, certrot.DefaultLeafTTL, certrot.WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("NewServerRotator: %v", err)
	}

	cliRot := certrot.NewCSRClient(cs, certrot.ClientConfig{
		NodeName:     "worker-1",
		ServerName:   "nucleusd.autonoma-system.svc.cluster.local",
		SignerName:   certrot.DefaultSignerName,
		Namespace:    certrot.DefaultNamespace,
		CASecretName: certrot.DefaultCASecretName,
		LeafTTL:      certrot.DefaultLeafTTL,
		Logger:       discardLogger(),
	})
	if err := cliRot.Bootstrap(ctx); err != nil {
		t.Fatalf("CSRClient.Bootstrap: %v", err)
	}

	res := runMTLSHandshake(t, srvRot.TLSConfig(), cliRot.TLSConfig())
	if res.tlsVersion != tls.VersionTLS13 {
		t.Errorf("TLS version = %#x, want TLS 1.3 (%#x)", res.tlsVersion, tls.VersionTLS13)
	}
	if res.clientCN != "receptord:worker-1" {
		t.Errorf("server saw client CN = %q, want %q", res.clientCN, "receptord:worker-1")
	}
	if res.serverSerial.Cmp(srvRot.Current().Leaf.SerialNumber) != 0 {
		t.Errorf("client saw server serial %s, want %s", res.serverSerial, srvRot.Current().Leaf.SerialNumber)
	}
	if res.clientSerial.Cmp(cliRot.Current().Leaf.SerialNumber) != 0 {
		t.Errorf("server saw client serial %s, want %s", res.clientSerial, cliRot.Current().Leaf.SerialNumber)
	}

	cancel()
	if err := <-signerDone; err != nil {
		t.Errorf("CSRSigner.Run returned error on cancel: %v", err)
	}
}

func TestCSRSignerDeniesInvalidRequests(t *testing.T) {
	caExtVal, err := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{IsCA: true})
	if err != nil {
		t.Fatalf("marshal basicConstraints: %v", err)
	}

	cases := []struct {
		name       string
		csr        *certificatesv1.CertificateSigningRequest
		wantReason string
	}{
		{
			name: "unauthorized username",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-user"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   "system:serviceaccount:default:rogue",
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageDigitalSignature, certificatesv1.UsageClientAuth},
					Request:    makeCSRPEM(t, "receptord:node-a", nil),
				},
			},
			wantReason: "UnauthorizedUsername",
		},
		{
			name: "server auth usage rejected",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "server-auth"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageDigitalSignature, certificatesv1.UsageServerAuth},
					Request:    makeCSRPEM(t, "receptord:node-a", nil),
				},
			},
			wantReason: "InvalidUsages",
		},
		{
			name: "mixed client and server auth usage rejected",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "mixed-usage"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth, certificatesv1.UsageServerAuth},
					Request:    makeCSRPEM(t, "receptord:node-a", nil),
				},
			},
			wantReason: "InvalidUsages",
		},
		{
			name: "empty usages rejected",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "empty-usage"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Request:    makeCSRPEM(t, "receptord:node-a", nil),
				},
			},
			wantReason: "InvalidUsages",
		},
		{
			name: "bad common name prefix",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-cn"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
					Request:    makeCSRPEM(t, "nucleusd", nil),
				},
			},
			wantReason: "InvalidCommonName",
		},
		{
			name: "empty node name suffix",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "empty-node-cn"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
					Request:    makeCSRPEM(t, "receptord:", nil),
				},
			},
			wantReason: "InvalidCommonName",
		},
		{
			name: "mismatched node-name extra claim",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "node-mismatch"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
					Extra: map[string]certificatesv1.ExtraValue{
						certrot.NodeNameExtraKey: {"node-b"},
					},
					Request: makeCSRPEM(t, "receptord:node-a", nil),
				},
			},
			wantReason: "NodeNameMismatch",
		},
		{
			name: "DNS SAN rejected",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "dns-san"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
					Request: makeCSRPEM(t, "receptord:node-a", func(r *x509.CertificateRequest) {
						r.DNSNames = []string{"nucleusd.autonoma-system.svc"}
					}),
				},
			},
			wantReason: "InvalidCSR",
		},
		{
			name: "CA basic constraints rejected",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "ca-csr"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
					Request: makeCSRPEM(t, "receptord:node-a", func(r *x509.CertificateRequest) {
						r.ExtraExtensions = []pkix.Extension{{
							Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
							Critical: true,
							Value:    caExtVal,
						}}
					}),
				},
			},
			wantReason: "InvalidCSR",
		},
		{
			name: "corrupt PEM rejected",
			csr: &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: "corrupt-pem"},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					SignerName: certrot.DefaultSignerName,
					Username:   certrot.DefaultAllowedUsername,
					Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
					Request:    []byte("not a pem block"),
				},
			},
			wantReason: "InvalidCSR",
		},
	}

	ca, err := certrot.LoadOrCreateCA(t.TempDir(), certrot.DefaultCATTL, time.Now)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cs := fake.NewSimpleClientset(tc.csr)
			signer := certrot.NewCSRSigner(cs, ca, certrot.SignerConfig{
				SignerName:      certrot.DefaultSignerName,
				AllowedUsername: certrot.DefaultAllowedUsername,
				LeafTTL:         certrot.DefaultLeafTTL,
				Logger:          discardLogger(),
			})
			done := make(chan error, 1)
			go func() { done <- signer.Run(ctx) }()

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				got, err := cs.CertificatesV1().CertificateSigningRequests().Get(ctx, tc.csr.Name, metav1.GetOptions{})
				if err != nil {
					t.Fatalf("get CSR: %v", err)
				}
				if len(got.Status.Certificate) > 0 {
					t.Fatalf("invalid CSR %s was issued a certificate", tc.csr.Name)
				}
				for _, cond := range got.Status.Conditions {
					if cond.Type == certificatesv1.CertificateDenied && cond.Status == corev1.ConditionTrue {
						if cond.Reason != tc.wantReason {
							t.Errorf("denial reason = %q, want %q (msg=%q)", cond.Reason, tc.wantReason, cond.Message)
						}
						cancel()
						<-done
						return
					}
				}
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
			<-done
			t.Fatalf("timed out waiting for CSR %s to be denied with reason %q", tc.csr.Name, tc.wantReason)
		})
	}
}

func TestServerAndClientAutoRotation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const shortTTL = 400 * time.Millisecond
	zeroJitter := func() float64 { return 0 }

	ca, err := certrot.LoadOrCreateCA(t.TempDir(), certrot.DefaultCATTL, time.Now)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	cs, watching := newAdmittingClientset(certrot.DefaultAllowedUsername, "worker-rot")
	if err := certrot.PublishCASecret(ctx, cs, certrot.DefaultNamespace, certrot.DefaultCASecretName, ca.CertPEM); err != nil {
		t.Fatalf("PublishCASecret: %v", err)
	}

	signer := certrot.NewCSRSigner(cs, ca, certrot.SignerConfig{
		SignerName:      certrot.DefaultSignerName,
		AllowedUsername: certrot.DefaultAllowedUsername,
		LeafTTL:         shortTTL,
		Logger:          discardLogger(),
	})
	signerDone := make(chan error, 1)
	go func() { signerDone <- signer.Run(ctx) }()
	waitForSignal(t, watching, "CSRSigner watch registration")

	srvRot, err := certrot.NewServerRotator(ca, certrot.DefaultServerHosts, shortTTL,
		certrot.WithJitter(zeroJitter),
		certrot.WithLogger(discardLogger()),
	)
	if err != nil {
		t.Fatalf("NewServerRotator: %v", err)
	}
	initSrvSerial := srvRot.Current().Leaf.SerialNumber

	cliRot := certrot.NewCSRClient(cs, certrot.ClientConfig{
		NodeName:     "worker-rot",
		ServerName:   "nucleusd.autonoma-system.svc.cluster.local",
		SignerName:   certrot.DefaultSignerName,
		Namespace:    certrot.DefaultNamespace,
		CASecretName: certrot.DefaultCASecretName,
		LeafTTL:      shortTTL,
		Jitter:       zeroJitter,
		Logger:       discardLogger(),
	})
	if err := cliRot.Bootstrap(ctx); err != nil {
		t.Fatalf("CSRClient.Bootstrap: %v", err)
	}
	initCliSerial := cliRot.Current().Leaf.SerialNumber

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); srvRot.Run(ctx) }()
	go func() { defer wg.Done(); cliRot.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srvChanged := srvRot.Current().Leaf.SerialNumber.Cmp(initSrvSerial) != 0
		cliChanged := cliRot.Current().Leaf.SerialNumber.Cmp(initCliSerial) != 0
		if srvChanged && cliChanged {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Stop the rotation loops before asserting exact serials on the handshake
	// so neither side rotates between reading Current() and dialing.
	cancel()
	wg.Wait()
	if err := <-signerDone; err != nil {
		t.Errorf("CSRSigner.Run returned error on cancel: %v", err)
	}

	curSrvSerial := srvRot.Current().Leaf.SerialNumber
	curCliSerial := cliRot.Current().Leaf.SerialNumber
	if curSrvSerial.Cmp(initSrvSerial) == 0 {
		t.Fatalf("server certificate did not rotate (still serial %s)", initSrvSerial)
	}
	if curCliSerial.Cmp(initCliSerial) == 0 {
		t.Fatalf("client certificate did not rotate (still serial %s)", initCliSerial)
	}

	res := runMTLSHandshake(t, srvRot.TLSConfig(), cliRot.TLSConfig())
	if res.tlsVersion != tls.VersionTLS13 {
		t.Errorf("TLS version = %#x, want TLS 1.3", res.tlsVersion)
	}
	if res.serverSerial.Cmp(curSrvSerial) != 0 {
		t.Errorf("client saw server serial %s, want rotated %s", res.serverSerial, curSrvSerial)
	}
	if res.clientSerial.Cmp(curCliSerial) != 0 {
		t.Errorf("server saw client serial %s, want rotated %s", res.clientSerial, curCliSerial)
	}
}
