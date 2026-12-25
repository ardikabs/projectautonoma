package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ardikabs/projectautonoma/internal/tlsconf"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func defaultTestOptions(t *testing.T) options {
	t.Helper()
	o, err := parseFlags(nil, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(nil): %v", err)
	}
	return o
}

func mustParseCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		t.Fatal("failed to decode PEM block")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	return cert
}

func TestParseFlagsDefaults(t *testing.T) {
	o, err := parseFlags(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.namespace != "autonoma-system" {
		t.Errorf("namespace = %q, want autonoma-system", o.namespace)
	}
	if o.caSecret != "autonoma-ca" || o.caKeySecret != "autonoma-ca-key" ||
		o.serverSecret != "nucleusd-tls" || o.clientSecret != "receptord-tls" {
		t.Errorf("secret names = %+v", o)
	}
	wantDNS := []string{
		"nucleusd",
		"nucleusd.autonoma-system",
		"nucleusd.autonoma-system.svc",
		"nucleusd.autonoma-system.svc.cluster.local",
	}
	if !slices.Equal(o.serverHosts.DNSNames, wantDNS) || len(o.serverHosts.IPs) != 0 {
		t.Errorf("serverHosts = %+v, want DNS=%v", o.serverHosts, wantDNS)
	}
	if o.caTTL != 730*24*time.Hour || o.leafTTL != 90*24*time.Hour || o.renewBefore != 30*24*time.Hour {
		t.Errorf("TTLs = ca:%v leaf:%v renew:%v", o.caTTL, o.leafTTL, o.renewBefore)
	}
}

func TestParseFlagsRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"positional", []string{"extra"}, `unexpected argument "extra"`},
		{"empty namespace", []string{"--namespace="}, "--namespace"},
		{"empty hosts", []string{"--server-hosts="}, "--server-hosts"},
		{"blank host entry", []string{"--server-hosts=nucleusd,,other"}, "empty entry"},
		{"ca and ca-key collide", []string{"--ca-secret=same", "--ca-key-secret=same"}, "must not share secret name"},
		{"ca ttl < leaf ttl", []string{"--ca-ttl=24h", "--leaf-ttl=48h", "--renew-before=12h"}, "--ca-ttl"},
		{"renew >= leaf ttl", []string{"--leaf-ttl=24h", "--renew-before=24h"}, "--renew-before"},
		{"non-positive ca ttl", []string{"--ca-ttl=0"}, "--ca-ttl"},
		{"non-positive leaf ttl", []string{"--leaf-ttl=-1h"}, "--leaf-ttl"},
		{"negative renew-before", []string{"--renew-before=-1m"}, "--renew-before"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFlags(tc.args, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("parseFlags(%v) = %v, want error containing %q", tc.args, err, tc.want)
			}
		})
	}
	if _, err := parseFlags([]string{"-h"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: err = %v, want flag.ErrHelp", err)
	}
}

func TestReconcileFreshAndIdempotent(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	o := defaultTestOptions(t)
	store := newKubeStore(cs, o.namespace)
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	res, err := reconcile(ctx, store, o, func() time.Time { return baseTime }, discardLogger())
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if !res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("first reconcile result = %+v, want all true", res)
	}

	// Verify Secret types, keys, and CA private key isolation.
	caSec, err := cs.CoreV1().Secrets(o.namespace).Get(ctx, "autonoma-ca", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get autonoma-ca: %v", err)
	}
	if caSec.Type != corev1.SecretTypeOpaque {
		t.Errorf("autonoma-ca type = %q, want Opaque", caSec.Type)
	}
	if _, hasKey := caSec.Data["ca.key"]; hasKey {
		t.Fatal("autonoma-ca must NEVER contain ca.key")
	}
	if len(caSec.Data["ca.crt"]) == 0 {
		t.Fatal("autonoma-ca missing ca.crt")
	}

	caKeySec, err := cs.CoreV1().Secrets(o.namespace).Get(ctx, "autonoma-ca-key", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get autonoma-ca-key: %v", err)
	}
	if caKeySec.Type != corev1.SecretTypeOpaque || len(caKeySec.Data["ca.key"]) == 0 {
		t.Errorf("autonoma-ca-key invalid: type=%q keys=%d", caKeySec.Type, len(caKeySec.Data))
	}

	srvSec, err := cs.CoreV1().Secrets(o.namespace).Get(ctx, "nucleusd-tls", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get nucleusd-tls: %v", err)
	}
	if srvSec.Type != corev1.SecretTypeTLS {
		t.Errorf("nucleusd-tls type = %q, want kubernetes.io/tls", srvSec.Type)
	}

	cliSec, err := cs.CoreV1().Secrets(o.namespace).Get(ctx, "receptord-tls", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get receptord-tls: %v", err)
	}
	if cliSec.Type != corev1.SecretTypeTLS {
		t.Errorf("receptord-tls type = %q, want kubernetes.io/tls", cliSec.Type)
	}

	// Verify X.509 constraints on CA and both leaves.
	caCert := mustParseCert(t, caSec.Data["ca.crt"])
	srvCert := mustParseCert(t, srvSec.Data["tls.crt"])
	cliCert := mustParseCert(t, cliSec.Data["tls.crt"])

	for name, cert := range map[string]*x509.Certificate{
		"ca": caCert, "server": srvCert, "client": cliCert,
	} {
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			t.Errorf("%s public key = %T, want ECDSA P-256", name, cert.PublicKey)
		}
		if wantNB := baseTime.Add(-time.Hour); !cert.NotBefore.Equal(wantNB) {
			t.Errorf("%s NotBefore = %v, want %v (1h backdate)", name, cert.NotBefore, wantNB)
		}
	}
	if !caCert.IsCA || !caCert.BasicConstraintsValid || caCert.MaxPathLen != 0 || !caCert.MaxPathLenZero {
		t.Errorf("CA constraints invalid: isCA=%v valid=%v maxPathLen=%d zero=%v",
			caCert.IsCA, caCert.BasicConstraintsValid, caCert.MaxPathLen, caCert.MaxPathLenZero)
	}
	if !srvCert.NotAfter.Equal(baseTime.Add(90 * 24 * time.Hour)) {
		t.Errorf("server NotAfter = %v, want +90d", srvCert.NotAfter)
	}
	if !slices.Equal(srvCert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Errorf("server EKU = %v, want [ServerAuth]", srvCert.ExtKeyUsage)
	}
	if !cliCert.NotAfter.Equal(baseTime.Add(90 * 24 * time.Hour)) {
		t.Errorf("client NotAfter = %v, want +90d", cliCert.NotAfter)
	}
	if !slices.Equal(cliCert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Errorf("client EKU = %v, want [ClientAuth]", cliCert.ExtKeyUsage)
	}
	if cliCert.Subject.CommonName != "receptord" {
		t.Errorf("client CN = %q, want receptord", cliCert.Subject.CommonName)
	}

	// Second run is a complete no-op with zero write actions.
	cs.ClearActions()
	res2, err := reconcile(ctx, store, o, func() time.Time { return baseTime.Add(24 * time.Hour) }, discardLogger())
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if res2.CACreated || res2.ServerIssued || res2.ClientIssued {
		t.Fatalf("second reconcile result = %+v, want all false", res2)
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() != "get" {
			t.Errorf("idempotent second run performed non-get action: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}

func TestReconcileRenewalWindow(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	o := defaultTestOptions(t)
	store := newKubeStore(cs, o.namespace)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if _, err := reconcile(ctx, store, o, func() time.Time { return t0 }, discardLogger()); err != nil {
		t.Fatal(err)
	}
	caBefore := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "autonoma-ca")["ca.crt"])
	srvBefore := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "nucleusd-tls")["tls.crt"])
	cliBefore := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "receptord-tls")["tls.crt"])

	// 59 days later -> 31 days left (> 30d) -> untouched.
	res, err := reconcile(ctx, store, o, func() time.Time { return t0.Add(59 * 24 * time.Hour) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if res.CACreated || res.ServerIssued || res.ClientIssued {
		t.Fatalf("at 31d left: got %+v, want no-op", res)
	}

	// 61 days later -> 29 days left (<= 30d) -> CA kept, both leaves reissued.
	res, err = reconcile(ctx, store, o, func() time.Time { return t0.Add(61 * 24 * time.Hour) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("at 29d left: got %+v, want CA kept and both leaves reissued", res)
	}
	caAfter := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "autonoma-ca")["ca.crt"])
	srvAfter := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "nucleusd-tls")["tls.crt"])
	cliAfter := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "receptord-tls")["tls.crt"])

	if caBefore.SerialNumber.Cmp(caAfter.SerialNumber) != 0 {
		t.Error("CA was replaced during leaf renewal")
	}
	if srvBefore.SerialNumber.Cmp(srvAfter.SerialNumber) == 0 {
		t.Error("server leaf was not reissued")
	}
	if cliBefore.SerialNumber.Cmp(cliAfter.SerialNumber) == 0 {
		t.Error("client leaf was not reissued")
	}
}

func TestReconcileRenewAndForceFlags(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	o := defaultTestOptions(t)
	store := newKubeStore(cs, o.namespace)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if _, err := reconcile(ctx, store, o, func() time.Time { return t0 }, discardLogger()); err != nil {
		t.Fatal(err)
	}
	ca1 := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "autonoma-ca")["ca.crt"])

	// --renew reissues leaves, preserves CA.
	oRenew := o
	oRenew.renew = true
	res, err := reconcile(ctx, store, oRenew, func() time.Time { return t0.Add(time.Hour) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("--renew result = %+v, want CA kept and leaves reissued", res)
	}
	ca2 := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "autonoma-ca")["ca.crt"])
	if ca1.SerialNumber.Cmp(ca2.SerialNumber) != 0 {
		t.Error("--renew replaced the CA")
	}

	// --force replaces CA and reissues both leaves.
	oForce := o
	oForce.force = true
	res, err = reconcile(ctx, store, oForce, func() time.Time { return t0.Add(2 * time.Hour) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if !res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("--force result = %+v, want all true", res)
	}
	ca3 := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "autonoma-ca")["ca.crt"])
	if ca2.SerialNumber.Cmp(ca3.SerialNumber) == 0 {
		t.Error("--force did not replace the CA")
	}
}

func TestReconcileServerHostsChangedAndWrongEKU(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	o := defaultTestOptions(t)
	store := newKubeStore(cs, o.namespace)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if _, err := reconcile(ctx, store, o, func() time.Time { return t0 }, discardLogger()); err != nil {
		t.Fatal(err)
	}

	// Adding a new SAN reissues only nucleusd-tls.
	o2, err := parseFlags([]string{"--server-hosts=nucleusd,nucleusd.autonoma-system.svc,127.0.0.1"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	res, err := reconcile(ctx, store, o2, func() time.Time { return t0.Add(time.Minute) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if res.CACreated || !res.ServerIssued || res.ClientIssued {
		t.Fatalf("SAN change result = %+v, want only ServerIssued", res)
	}

	// Overwriting receptord-tls with the server cert (wrong EKU) causes only receptord-tls to be reissued.
	srvData := mustGetSecretData(t, cs, o.namespace, "nucleusd-tls")
	if err := store.Put(ctx, "receptord-tls", corev1.SecretTypeTLS, map[string][]byte{
		"tls.crt": srvData["tls.crt"],
		"tls.key": srvData["tls.key"],
	}); err != nil {
		t.Fatal(err)
	}
	res, err = reconcile(ctx, store, o2, func() time.Time { return t0.Add(2 * time.Minute) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if res.CACreated || res.ServerIssued || !res.ClientIssued {
		t.Fatalf("wrong EKU result = %+v, want only ClientIssued", res)
	}
}

func TestReconcileExpiredCAAndMissingCAKey(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	o := defaultTestOptions(t)
	store := newKubeStore(cs, o.namespace)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if _, err := reconcile(ctx, store, o, func() time.Time { return t0 }, discardLogger()); err != nil {
		t.Fatal(err)
	}
	ca1 := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "autonoma-ca")["ca.crt"])

	// Past CA expiry (731 days later): CA and both leaves must be replaced.
	res, err := reconcile(ctx, store, o, func() time.Time { return t0.Add(731 * 24 * time.Hour) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if !res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("expired CA result = %+v, want all true", res)
	}
	ca2 := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, "autonoma-ca")["ca.crt"])
	if ca1.SerialNumber.Cmp(ca2.SerialNumber) == 0 {
		t.Error("expired CA was not replaced")
	}

	// If autonoma-ca-key is deleted, certgen regenerates CA + CA key + leaves cleanly.
	if err := cs.CoreV1().Secrets(o.namespace).Delete(ctx, "autonoma-ca-key", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	res, err = reconcile(ctx, store, o, func() time.Time { return t0.Add(732 * 24 * time.Hour) }, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if !res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("missing CA key result = %+v, want all true", res)
	}
}

func TestGeneratedCertsMTLSHandshakeWithTLSConf(t *testing.T) {
	dir := t.TempDir()
	o, err := parseFlags([]string{"--out-dir=" + dir}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	store := newDirStore(dir, o.caSecret, o.caKeySecret, o.serverSecret, o.clientSecret)
	res, err := reconcile(context.Background(), store, o, time.Now, discardLogger())
	if err != nil {
		t.Fatalf("reconcile out-dir: %v", err)
	}
	if !res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("out-dir reconcile = %+v, want all true", res)
	}

	// Private keys must be 0600.
	for _, keyFile := range []string{"ca.key", "nucleusd.key", "receptord.key"} {
		fi, err := os.Stat(filepath.Join(dir, keyFile))
		if err != nil {
			t.Fatalf("stat %s: %v", keyFile, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 0600", keyFile, fi.Mode().Perm())
		}
	}

	// Second out-dir run must be idempotent.
	res2, err := reconcile(context.Background(), store, o, time.Now, discardLogger())
	if err != nil {
		t.Fatalf("second out-dir reconcile: %v", err)
	}
	if res2.CACreated || res2.ServerIssued || res2.ClientIssued {
		t.Fatalf("second out-dir reconcile = %+v, want all false", res2)
	}

	serverFiles := tlsconf.Files{
		CA:   filepath.Join(dir, "ca.crt"),
		Cert: filepath.Join(dir, "nucleusd.crt"),
		Key:  filepath.Join(dir, "nucleusd.key"),
	}
	clientFiles := tlsconf.Files{
		CA:   filepath.Join(dir, "ca.crt"),
		Cert: filepath.Join(dir, "receptord.crt"),
		Key:  filepath.Join(dir, "receptord.key"),
	}

	srvCfg, err := tlsconf.ServerConfig(serverFiles, tlsconf.WithLogger(discardLogger()))
	if err != nil {
		t.Fatalf("tlsconf.ServerConfig: %v", err)
	}

	// Verify real TLS 1.3 mTLS handshake succeeds for every default SAN.
	for _, san := range o.serverHosts.DNSNames {
		t.Run("san/"+san, func(t *testing.T) {
			cliCfg, err := tlsconf.ClientConfig(clientFiles, san, tlsconf.WithLogger(discardLogger()))
			if err != nil {
				t.Fatalf("tlsconf.ClientConfig(%q): %v", san, err)
			}
			srvState, cliState, err := doMTLSHandshake(srvCfg, cliCfg)
			if err != nil {
				t.Fatalf("TLS 1.3 mTLS handshake for SAN %q failed: %v", san, err)
			}
			if srvState.Version != tls.VersionTLS13 || cliState.Version != tls.VersionTLS13 {
				t.Errorf("TLS versions = server:%x client:%x, want TLS 1.3 (%x)", srvState.Version, cliState.Version, tls.VersionTLS13)
			}
			if len(srvState.PeerCertificates) == 0 || srvState.PeerCertificates[0].Subject.CommonName != "receptord" {
				t.Errorf("server saw unexpected client peer certs: %v", srvState.PeerCertificates)
			}
			if len(cliState.PeerCertificates) == 0 || cliState.PeerCertificates[0].Subject.CommonName != "nucleusd" {
				t.Errorf("client saw unexpected server peer certs: %v", cliState.PeerCertificates)
			}
		})
	}

	// Negative test 1: wrong ServerName must fail.
	t.Run("wrong-server-name", func(t *testing.T) {
		cliCfg, err := tlsconf.ClientConfig(clientFiles, "not-nucleusd.autonoma-system.svc", tlsconf.WithLogger(discardLogger()))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := doMTLSHandshake(srvCfg, cliCfg); err == nil {
			t.Fatal("handshake succeeded with wrong ServerName, want failure")
		}
	})

	// Negative test 2: presenting server cert (ServerAuth EKU) as client cert must fail.
	t.Run("wrong-eku-as-client", func(t *testing.T) {
		badClientCfg, err := tlsconf.ClientConfig(serverFiles, "nucleusd.autonoma-system.svc", tlsconf.WithLogger(discardLogger()))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := doMTLSHandshake(srvCfg, badClientCfg); err == nil {
			t.Fatal("handshake succeeded with ServerAuth cert used as client cert, want failure")
		}
	})

	// Negative test 3: presenting client cert from another CA must fail.
	t.Run("other-ca-client", func(t *testing.T) {
		otherDir := t.TempDir()
		otherStore := newDirStore(otherDir, o.caSecret, o.caKeySecret, o.serverSecret, o.clientSecret)
		if _, err := reconcile(context.Background(), otherStore, o, time.Now, discardLogger()); err != nil {
			t.Fatal(err)
		}
		otherClient := tlsconf.Files{
			CA:   filepath.Join(dir, "ca.crt"), // trusts original server CA
			Cert: filepath.Join(otherDir, "receptord.crt"),
			Key:  filepath.Join(otherDir, "receptord.key"),
		}
		cliCfg, err := tlsconf.ClientConfig(otherClient, "nucleusd.autonoma-system.svc", tlsconf.WithLogger(discardLogger()))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := doMTLSHandshake(srvCfg, cliCfg); err == nil {
			t.Fatal("handshake succeeded with client cert from unrelated CA, want failure")
		}
	})
}

func doMTLSHandshake(srvCfg, cliCfg *tls.Config) (srvState, cliState tls.ConnectionState, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return srvState, cliState, err
	}
	defer ln.Close()

	type srvResult struct {
		state tls.ConnectionState
		err   error
	}
	srvCh := make(chan srvResult, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		sconn := tls.Server(raw, srvCfg)
		if err := sconn.Handshake(); err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		st := sconn.ConnectionState()
		// Read one byte from client and echo back so TLS 1.3 post-handshake
		// client-auth alerts propagate and both sides complete cleanly.
		buf := make([]byte, 1)
		if _, rerr := io.ReadFull(sconn, buf); rerr != nil {
			srvCh <- srvResult{state: st, err: rerr}
			return
		}
		if _, werr := sconn.Write(buf); werr != nil {
			srvCh <- srvResult{state: st, err: werr}
			return
		}
		_ = sconn.Close()
		srvCh <- srvResult{state: st}
	}()

	rawCli, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		return srvState, cliState, err
	}
	defer rawCli.Close()
	_ = rawCli.SetDeadline(time.Now().Add(5 * time.Second))
	cconn := tls.Client(rawCli, cliCfg)
	if err := cconn.Handshake(); err != nil {
		res := <-srvCh
		return res.state, cliState, err
	}
	cliState = cconn.ConnectionState()
	// Write a byte and read the echo (TLS 1.3 delivers client-cert rejection
	// alerts on Read after the server verifies the client certificate).
	if _, err := cconn.Write([]byte("x")); err != nil {
		res := <-srvCh
		return res.state, cliState, err
	}
	buf := make([]byte, 1)
	_, cliReadErr := io.ReadFull(cconn, buf)
	_ = cconn.Close()
	res := <-srvCh
	if res.err != nil {
		return res.state, cliState, res.err
	}
	if cliReadErr != nil {
		return res.state, cliState, cliReadErr
	}
	return res.state, cliState, nil
}

func mustGetSecretData(t *testing.T, cs *fake.Clientset, ns, name string) map[string][]byte {
	t.Helper()
	sec, err := cs.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get secret %s/%s: %v", ns, name, err)
	}
	return sec.Data
}

type manifestArgBlock struct {
	ref  string
	args []string
}

func manifestArgBlocks(t *testing.T, path string) []manifestArgBlock {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	indent := func(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }
	unquote := func(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

	var blocks []manifestArgBlock
	var kind, name string
	inMetadata := false
	argsIndent := -1
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" {
			kind, name = "", ""
			inMetadata = false
			argsIndent = -1
			continue
		}
		if argsIndent >= 0 {
			switch {
			case trimmed == "" || strings.HasPrefix(trimmed, "#"):
				continue
			case indent(line) > argsIndent && strings.HasPrefix(trimmed, "- "):
				blocks[len(blocks)-1].args = append(blocks[len(blocks)-1].args, unquote(strings.TrimPrefix(trimmed, "- ")))
				continue
			default:
				argsIndent = -1
			}
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		ind := indent(line)
		switch {
		case ind == 0 && strings.HasPrefix(trimmed, "kind:"):
			kind = unquote(strings.TrimPrefix(trimmed, "kind:"))
			inMetadata = false
		case ind == 0 && trimmed == "metadata:":
			inMetadata = true
		case ind == 0:
			inMetadata = false
		case inMetadata && ind == 2 && strings.HasPrefix(trimmed, "name:"):
			name = unquote(strings.TrimPrefix(trimmed, "name:"))
		case trimmed == "args:":
			argsIndent = ind
			blocks = append(blocks, manifestArgBlock{ref: kind + "/" + name})
		}
	}
	return blocks
}

func TestDeployManifestCertgenArgsAreAccepted(t *testing.T) {
	const path = "../../deploy/k8s/base/certgen.yaml"
	blocks := manifestArgBlocks(t, path)
	wantRefs := []string{"Job/autonoma-certgen", "CronJob/autonoma-certgen-renew"}
	if len(blocks) != len(wantRefs) {
		t.Fatalf("%s has %d args: lists, want %d", path, len(blocks), len(wantRefs))
	}
	byRef := make(map[string][]string, len(blocks))
	for _, b := range blocks {
		if _, dup := byRef[b.ref]; dup {
			t.Fatalf("%s has duplicate args: list for %s", path, b.ref)
		}
		byRef[b.ref] = b.args
	}
	for _, ref := range wantRefs {
		args, ok := byRef[ref]
		if !ok {
			t.Fatalf("%s missing args: list for %s (got %v)", path, ref, blocks)
		}
		o, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatalf("%s: parseFlags(%q) = %v: certgen would exit 2 in the cluster", ref, args, err)
		}
		if o.namespace != "autonoma-system" {
			t.Errorf("%s: namespace = %q, want autonoma-system", ref, o.namespace)
		}
		if !slices.Contains(o.serverHosts.DNSNames, "nucleusd.autonoma-system.svc") {
			t.Errorf("%s: serverHosts = %v, missing nucleusd.autonoma-system.svc", ref, o.serverHosts.DNSNames)
		}
	}
	if !slices.Equal(byRef[wantRefs[0]], byRef[wantRefs[1]]) {
		t.Errorf("%s args %q differ from %s args %q", wantRefs[0], byRef[wantRefs[0]], wantRefs[1], byRef[wantRefs[1]])
	}
}

// racingStore simulates a concurrent certgen Job whose initial Get sees no CA
// secrets while another Job has already created them in the underlying Store.
type racingStore struct {
	inner     Store
	hideFirst map[string]bool
}

func (s *racingStore) Get(ctx context.Context, name string) (map[string][]byte, bool, error) {
	if s.hideFirst[name] {
		delete(s.hideFirst, name)
		return nil, false, nil
	}
	return s.inner.Get(ctx, name)
}

func (s *racingStore) Create(ctx context.Context, name string, secretType corev1.SecretType, data map[string][]byte) error {
	return s.inner.Create(ctx, name, secretType, data)
}

func (s *racingStore) Put(ctx context.Context, name string, secretType corev1.SecretType, data map[string][]byte) error {
	return s.inner.Put(ctx, name, secretType, data)
}

func TestReconcileConcurrentCAAdoption(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	o := defaultTestOptions(t)
	base := newKubeStore(cs, o.namespace)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// Job 1 wins and creates the CA + leaves.
	if _, err := reconcile(ctx, base, o, func() time.Time { return t0 }, discardLogger()); err != nil {
		t.Fatalf("job 1 reconcile: %v", err)
	}
	winnerCA := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, o.caSecret)["ca.crt"])

	// Job 2 observed missing CA secrets before Job 1 wrote them, then races on Create.
	racer := &racingStore{
		inner: base,
		hideFirst: map[string]bool{
			o.caSecret:    true,
			o.caKeySecret: true,
		},
	}
	res, err := reconcile(ctx, racer, o, func() time.Time { return t0.Add(time.Second) }, discardLogger())
	if err != nil {
		t.Fatalf("job 2 reconcile: %v", err)
	}
	if res.CACreated {
		t.Errorf("job 2 reported CACreated=true after losing race, want false")
	}
	afterCA := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, o.caSecret)["ca.crt"])
	if winnerCA.SerialNumber.Cmp(afterCA.SerialNumber) != 0 {
		t.Fatalf("losing job overwrote winning CA serial %v with %v", winnerCA.SerialNumber, afterCA.SerialNumber)
	}

	// Partial concurrent write (only caKeySecret exists) returns a retryable error
	// without overwriting caKeySecret.
	csPartial := fake.NewSimpleClientset()
	partialStore := newKubeStore(csPartial, o.namespace)
	firstCA, err := generateCA(t0, o.caTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := partialStore.Create(ctx, o.caKeySecret, corev1.SecretTypeOpaque, map[string][]byte{"ca.key": firstCA.KeyPEM}); err != nil {
		t.Fatal(err)
	}
	racerPartial := &racingStore{
		inner:     partialStore,
		hideFirst: map[string]bool{o.caSecret: true, o.caKeySecret: true},
	}
	if _, err := reconcile(ctx, racerPartial, o, func() time.Time { return t0 }, discardLogger()); err == nil {
		t.Fatal("partial concurrent CA write succeeded, want retryable error")
	}
	gotKey := mustGetSecretData(t, csPartial, o.namespace, o.caKeySecret)["ca.key"]
	if string(gotKey) != string(firstCA.KeyPEM) {
		t.Error("partial concurrent CA write overwrote existing ca.key")
	}

	// dirStore.Create also rejects existing files without overwriting.
	dir := t.TempDir()
	ds := newDirStore(dir, o.caSecret, o.caKeySecret, o.serverSecret, o.clientSecret)
	if err := ds.Create(ctx, o.caKeySecret, corev1.SecretTypeOpaque, map[string][]byte{"ca.key": []byte("original")}); err != nil {
		t.Fatalf("dirStore.Create first: %v", err)
	}
	if err := ds.Create(ctx, o.caKeySecret, corev1.SecretTypeOpaque, map[string][]byte{"ca.key": []byte("overwrite")}); !errors.Is(err, errAlreadyExists) {
		t.Fatalf("dirStore.Create second = %v, want errAlreadyExists", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil || string(raw) != "original" {
		t.Errorf("dirStore.Create modified existing file: %q, %v", string(raw), err)
	}
}

func TestLeafNotAfterClampedToCAAndParseCAKeyUsage(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	o := defaultTestOptions(t)
	store := newKubeStore(cs, o.namespace)
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if _, err := reconcile(ctx, store, o, func() time.Time { return t0 }, discardLogger()); err != nil {
		t.Fatal(err)
	}
	caCert := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, o.caSecret)["ca.crt"])

	// 10 days before CA expiry (leafTTL is 90 days): renewed leaves must be
	// clamped to caCert.NotAfter.
	nearExpiry := caCert.NotAfter.Add(-10 * 24 * time.Hour)
	oRenew := o
	oRenew.renew = true
	res, err := reconcile(ctx, store, oRenew, func() time.Time { return nearExpiry }, discardLogger())
	if err != nil {
		t.Fatalf("reconcile near CA expiry: %v", err)
	}
	if res.CACreated || !res.ServerIssued || !res.ClientIssued {
		t.Fatalf("near expiry result = %+v, want CA kept and both leaves reissued", res)
	}
	for _, secName := range []string{o.serverSecret, o.clientSecret} {
		leaf := mustParseCert(t, mustGetSecretData(t, cs, o.namespace, secName)["tls.crt"])
		if leaf.NotAfter.After(caCert.NotAfter) {
			t.Errorf("%s NotAfter (%v) exceeds CA NotAfter (%v)", secName, leaf.NotAfter, caCert.NotAfter)
		}
		if !leaf.NotAfter.Equal(caCert.NotAfter) {
			t.Errorf("%s NotAfter = %v, want clamped to CA NotAfter %v", secName, leaf.NotAfter, caCert.NotAfter)
		}
	}

	// parseCA must reject an IsCA=true certificate lacking KeyUsageCertSign.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "bad-ca"},
		NotBefore:             t0.Add(-time.Hour),
		NotAfter:              t0.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := encodeECKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseCA(certPEM, keyPEM, t0); err == nil || !strings.Contains(err.Error(), "KeyUsageCertSign") {
		t.Errorf("parseCA without KeyUsageCertSign = %v, want error naming KeyUsageCertSign", err)
	}
}
