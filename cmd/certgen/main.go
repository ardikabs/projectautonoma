// Command certgen idempotently generates and renews the mTLS PKI for
// Project Autonoma (nucleusd server and receptord client).
//
// In its default Kubernetes mode it runs as a short-lived Job and manages four
// Secrets in a single namespace:
//
//   - autonoma-ca     (Opaque, ca.crt): trust anchor mounted by nucleusd and receptord
//   - autonoma-ca-key (Opaque, ca.key): CA private key, never mounted by workloads
//   - nucleusd-tls    (kubernetes.io/tls): server certificate (ExtKeyUsageServerAuth)
//   - receptord-tls   (kubernetes.io/tls): client certificate (ExtKeyUsageClientAuth)
//
// With --out-dir it reads and writes PEM files locally without contacting a
// Kubernetes API server.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	defaultNamespace    = "autonoma-system"
	defaultCASecret     = "autonoma-ca"
	defaultCAKeySecret  = "autonoma-ca-key"
	defaultServerSecret = "nucleusd-tls"
	defaultClientSecret = "receptord-tls"
	defaultServerHosts  = "nucleusd,nucleusd.autonoma-system,nucleusd.autonoma-system.svc,nucleusd.autonoma-system.svc.cluster.local"

	runTimeout = 60 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:]))
}

type options struct {
	namespace    string
	caSecret     string
	caKeySecret  string
	serverSecret string
	clientSecret string
	serverHosts  hostList
	caTTL        time.Duration
	leafTTL      time.Duration
	renewBefore  time.Duration
	renew        bool
	force        bool
	outDir       string
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	var serverHostsCSV string
	fs := flag.NewFlagSet("certgen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.namespace, "namespace", defaultNamespace, "Kubernetes namespace where mTLS Secrets live")
	fs.StringVar(&o.caSecret, "ca-secret", defaultCASecret, "Secret name for the public CA certificate (key: ca.crt)")
	fs.StringVar(&o.caKeySecret, "ca-key-secret", defaultCAKeySecret, "Secret name for the CA private key (key: ca.key; never mounted by workloads)")
	fs.StringVar(&o.serverSecret, "server-secret", defaultServerSecret, "TLS Secret name for nucleusd server certificate")
	fs.StringVar(&o.clientSecret, "client-secret", defaultClientSecret, "TLS Secret name for receptord client certificate")
	fs.StringVar(&serverHostsCSV, "server-hosts", defaultServerHosts, "comma-separated DNS names or IP addresses for nucleusd-tls SANs")
	fs.DurationVar(&o.caTTL, "ca-ttl", defaultCATTL, "lifetime of a newly generated CA certificate")
	fs.DurationVar(&o.leafTTL, "leaf-ttl", defaultLeafTTL, "lifetime of newly issued server and client certificates")
	fs.DurationVar(&o.renewBefore, "renew-before", defaultRenewBefore, "reissue leaf certificates with at most this much validity remaining")
	fs.BoolVar(&o.renew, "renew", false, "reissue leaf certificates now while keeping the existing CA")
	fs.BoolVar(&o.force, "force", false, "replace the CA and reissue all leaf certificates")
	fs.StringVar(&o.outDir, "out-dir", "", "write PEM files to this local directory instead of talking to Kubernetes")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if o.outDir == "" && strings.TrimSpace(o.namespace) == "" {
		return o, errors.New("--namespace must not be empty")
	}
	if err := checkSecretNames(o); err != nil {
		return o, err
	}
	hosts, err := parseHosts(serverHostsCSV)
	if err != nil {
		return o, err
	}
	o.serverHosts = hosts
	switch {
	case o.caTTL <= 0:
		return o, fmt.Errorf("--ca-ttl must be positive, got %v", o.caTTL)
	case o.leafTTL <= 0:
		return o, fmt.Errorf("--leaf-ttl must be positive, got %v", o.leafTTL)
	case o.caTTL < o.leafTTL:
		return o, fmt.Errorf("--ca-ttl (%v) must not be less than --leaf-ttl (%v)", o.caTTL, o.leafTTL)
	case o.renewBefore < 0:
		return o, fmt.Errorf("--renew-before must be non-negative, got %v", o.renewBefore)
	case o.renewBefore >= o.leafTTL:
		return o, fmt.Errorf("--renew-before (%v) must be less than --leaf-ttl (%v)", o.renewBefore, o.leafTTL)
	}
	return o, nil
}

func checkSecretNames(o options) error {
	names := []struct{ flag, val string }{
		{"--ca-secret", o.caSecret},
		{"--ca-key-secret", o.caKeySecret},
		{"--server-secret", o.serverSecret},
		{"--client-secret", o.clientSecret},
	}
	seen := make(map[string]string, len(names))
	for _, n := range names {
		if strings.TrimSpace(n.val) == "" {
			return fmt.Errorf("%s must not be empty", n.flag)
		}
		if prev, dup := seen[n.val]; dup {
			return fmt.Errorf("%s and %s must not share secret name %q", prev, n.flag, n.val)
		}
		seen[n.val] = n.flag
	}
	return nil
}

// result records which materials reconcile generated or reissued.
type result struct {
	CACreated    bool
	ServerIssued bool
	ClientIssued bool
}

func reconcile(ctx context.Context, store Store, o options, nowFn func() time.Time, log *slog.Logger) (result, error) {
	now := nowFn().UTC()
	var res result

	ca, err := ensureCA(ctx, store, o, now, &res, log)
	if err != nil {
		return res, err
	}
	if err := ensureLeaf(ctx, store, ca, o.serverSecret, serverCommonName, x509.ExtKeyUsageServerAuth, o.serverHosts, o, now, res.CACreated, &res.ServerIssued, log); err != nil {
		return res, err
	}
	if err := ensureLeaf(ctx, store, ca, o.clientSecret, clientCommonName, x509.ExtKeyUsageClientAuth, hostList{}, o, now, res.CACreated, &res.ClientIssued, log); err != nil {
		return res, err
	}
	return res, nil
}

func warnCAExpiry(ca *certPair, o options, now time.Time, log *slog.Logger) {
	if ca.Cert.NotAfter.Sub(now) < o.leafTTL {
		log.Warn("existing CA expires within leaf TTL; plan a --force rotation",
			"secret", o.caSecret,
			"not_after", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}
}

func adoptConcurrentCA(ctx context.Context, store Store, o options, now time.Time, log *slog.Logger) (*certPair, error) {
	caData, caFound, err := store.Get(ctx, o.caSecret)
	if err != nil {
		return nil, err
	}
	keyData, keyFound, err := store.Get(ctx, o.caKeySecret)
	if err != nil {
		return nil, err
	}
	if !caFound || !keyFound {
		return nil, fmt.Errorf("concurrent CA creation in progress (%s exists=%v, %s exists=%v); retry",
			o.caSecret, caFound, o.caKeySecret, keyFound)
	}
	ca, err := parseCA(caData["ca.crt"], keyData["ca.key"], now)
	if err != nil {
		return nil, fmt.Errorf("concurrent CA creation left unusable CA (%s/%s); retry: %w", o.caSecret, o.caKeySecret, err)
	}
	warnCAExpiry(ca, o, now, log)
	log.Info("adopted concurrently created CA",
		"secret", o.caSecret,
		"serial", ca.Cert.SerialNumber.String(),
		"not_after", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	return ca, nil
}

func ensureCA(ctx context.Context, store Store, o options, now time.Time, res *result, log *slog.Logger) (*certPair, error) {
	var caFound, keyFound bool
	if !o.force {
		caData, cf, err := store.Get(ctx, o.caSecret)
		if err != nil {
			return nil, err
		}
		keyData, kf, err := store.Get(ctx, o.caKeySecret)
		if err != nil {
			return nil, err
		}
		caFound, keyFound = cf, kf
		if caFound && keyFound {
			ca, err := parseCA(caData["ca.crt"], keyData["ca.key"], now)
			if err == nil {
				warnCAExpiry(ca, o, now, log)
				log.Info("reusing existing CA",
					"secret", o.caSecret,
					"serial", ca.Cert.SerialNumber.String(),
					"not_after", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
				return ca, nil
			}
			log.Warn("existing CA is unusable; generating a new CA", "secret", o.caSecret, "reason", err)
		}
	}

	ca, err := generateCA(now, o.caTTL)
	if err != nil {
		return nil, err
	}

	if !o.force && !caFound && !keyFound {
		err := store.Create(ctx, o.caKeySecret, corev1.SecretTypeOpaque, map[string][]byte{
			"ca.key": ca.KeyPEM,
		})
		if err == nil {
			err = store.Create(ctx, o.caSecret, corev1.SecretTypeOpaque, map[string][]byte{
				"ca.crt": ca.CertPEM,
			})
		}
		if errors.Is(err, errAlreadyExists) {
			return adoptConcurrentCA(ctx, store, o, now, log)
		}
		if err != nil {
			return nil, err
		}
	} else {
		// Write caKeySecret before caSecret so readers do not see a new public
		// CA paired with an old key.
		if err := store.Put(ctx, o.caKeySecret, corev1.SecretTypeOpaque, map[string][]byte{
			"ca.key": ca.KeyPEM,
		}); err != nil {
			return nil, err
		}
		if err := store.Put(ctx, o.caSecret, corev1.SecretTypeOpaque, map[string][]byte{
			"ca.crt": ca.CertPEM,
		}); err != nil {
			return nil, err
		}
	}

	res.CACreated = true
	log.Info("generated CA",
		"ca_secret", o.caSecret,
		"ca_key_secret", o.caKeySecret,
		"serial", ca.Cert.SerialNumber.String(),
		"not_after", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	return ca, nil
}

func ensureLeaf(
	ctx context.Context,
	store Store,
	ca *certPair,
	secretName, cn string,
	eku x509.ExtKeyUsage,
	hosts hostList,
	o options,
	now time.Time,
	caChanged bool,
	issued *bool,
	log *slog.Logger,
) error {
	if !o.force && !o.renew && !caChanged {
		data, found, err := store.Get(ctx, secretName)
		if err != nil {
			return err
		}
		if found && leafUsable(data["tls.crt"], data["tls.key"], ca.Cert, eku, hosts, now, o.renewBefore) {
			log.Info("keeping existing leaf certificate", "secret", secretName, "cn", cn)
			return nil
		}
	}

	leaf, err := issueLeaf(ca, cn, eku, hosts, now, o.leafTTL)
	if err != nil {
		return err
	}
	if err := store.Put(ctx, secretName, corev1.SecretTypeTLS, map[string][]byte{
		"tls.crt": leaf.CertPEM,
		"tls.key": leaf.KeyPEM,
	}); err != nil {
		return err
	}
	*issued = true
	log.Info("issued leaf certificate",
		"secret", secretName,
		"cn", cn,
		"serial", leaf.Cert.SerialNumber.String(),
		"not_after", leaf.Cert.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func newKubeClient() (kubernetes.Interface, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster kubernetes config: %w", err)
	}
	return kubernetes.NewForConfig(cfg)
}

func run(args []string) int {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)

	o, err := parseFlags(args, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "certgen:", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	var store Store
	if o.outDir != "" {
		log.Info("certgen starting", "version", version, "mode", "out-dir", "out_dir", o.outDir)
		store = newDirStore(o.outDir, o.caSecret, o.caKeySecret, o.serverSecret, o.clientSecret)
	} else {
		log.Info("certgen starting", "version", version, "mode", "kubernetes", "namespace", o.namespace)
		client, err := newKubeClient()
		if err != nil {
			log.Error("kubernetes client", "err", err)
			return 1
		}
		store = newKubeStore(client, o.namespace)
	}

	res, err := reconcile(ctx, store, o, time.Now, log)
	if err != nil {
		log.Error("certgen failed", "err", err)
		return 1
	}
	log.Info("certgen complete",
		"ca_created", res.CACreated,
		"server_issued", res.ServerIssued,
		"client_issued", res.ClientIssued)
	return 0
}
