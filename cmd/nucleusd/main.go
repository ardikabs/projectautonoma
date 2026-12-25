// Command nucleusd is the minimal control plane: it ingests the telemetry
// every receptord streams over gRPC and serves the aggregate as a JSON API
// and Prometheus metrics over HTTP.
//
// The gRPC stream is mutually authenticated TLS 1.3: a receptord must present
// a certificate signed by the CA given with --tls-ca. Plaintext is available
// only with an explicit --insecure. The HTTP API is always plaintext; it is
// read-only and meant for in-cluster use.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/certrot"
	"github.com/ardikabs/projectautonoma/internal/nucleus"
	"github.com/ardikabs/projectautonoma/internal/tlsconf"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	// receptord clamps the flush interval to this range, so a value outside
	// it would not do what the flag says.
	minFlushInterval = 100 * time.Millisecond
	maxFlushInterval = 10 * time.Second

	defaultWorkloadTTL     = 10 * time.Minute
	defaultPersistInterval = time.Second

	readHeaderTimeout = 5 * time.Second
	shutdownGrace     = 5 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// options is the parsed command line.
type options struct {
	grpcListen         string
	httpListen         string
	flushInterval      time.Duration
	dataDir            string
	workloadTTL        time.Duration
	persistInterval    time.Duration
	tls                tlsconf.Files // all three set, or none (with insecure or tls-auto)
	tlsAuto            bool
	tlsServerHosts     string
	tlsSignerName      string
	tlsAllowedUsername string
	tlsNamespace       string
	tlsCASecret        string
	tlsLeafTTL         time.Duration
	insecure           bool
}

// parseFlags parses args. It returns flag.ErrHelp for -h.
func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("nucleusd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.grpcListen, "grpc-listen", ":7443", "address the receptords stream to (gRPC over mTLS, or plaintext with --insecure)")
	fs.StringVar(&o.httpListen, "http-listen", ":8080", "address of the HTTP API, /metrics and /healthz")
	fs.DurationVar(&o.flushInterval, "flush-interval", 500*time.Millisecond, "harvest interval directed to every receptord, 100ms..10s")
	fs.StringVar(&o.dataDir, "data-dir", "", "directory for embedded SQLite WAL persistence (empty disables persistence and runs in memory)")
	fs.DurationVar(&o.workloadTTL, "workload-ttl", defaultWorkloadTTL, "how long an unseen workload is kept in memory and across restarts (must be > 0)")
	fs.DurationVar(&o.persistInterval, "persist-interval", defaultPersistInterval, "interval between background SQLite WAL syncs when --data-dir is set (must be > 0)")
	fs.StringVar(&o.tls.CA, "tls-ca", "", "PEM file with the CA that signs the receptord client certificates")
	fs.StringVar(&o.tls.Cert, "tls-cert", "", "PEM file with the server certificate chain")
	fs.StringVar(&o.tls.Key, "tls-key", "", "PEM file with the private key of --tls-cert")
	fs.BoolVar(&o.tlsAuto, "tls-auto", false, "manage Autonoma CA in --data-dir, publish ca.crt to --tls-ca-secret, auto-rotate in-memory server cert, and approve/sign receptord CSRs via certificates.k8s.io/v1")
	fs.StringVar(&o.tlsServerHosts, "tls-server-hosts", strings.Join(certrot.DefaultServerHosts, ","), "comma-separated DNS/IP SANs for the auto-rotated server certificate")
	fs.StringVar(&o.tlsSignerName, "tls-signer-name", certrot.DefaultSignerName, "certificates.k8s.io/v1 signerName served by nucleusd for receptord CSRs")
	fs.StringVar(&o.tlsAllowedUsername, "tls-allowed-username", certrot.DefaultAllowedUsername, "Kubernetes username permitted to request receptord client certificates (empty allows any)")
	fs.StringVar(&o.tlsNamespace, "tls-namespace", certrot.DefaultNamespace, "namespace in which nucleusd publishes --tls-ca-secret")
	fs.StringVar(&o.tlsCASecret, "tls-ca-secret", certrot.DefaultCASecretName, "Secret name in which nucleusd publishes ca.crt")
	fs.DurationVar(&o.tlsLeafTTL, "tls-leaf-ttl", certrot.DefaultLeafTTL, "lifetime of auto-rotated server and signed client certificates (must be > 0)")
	fs.BoolVar(&o.insecure, "insecure", false, "serve the gRPC stream in plaintext, without authentication (development only; excludes --tls-*)")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	switch {
	case fs.NArg() > 0:
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case o.flushInterval < minFlushInterval || o.flushInterval > maxFlushInterval:
		return o, fmt.Errorf("--flush-interval is %v, want %v..%v", o.flushInterval, minFlushInterval, maxFlushInterval)
	case o.workloadTTL <= 0:
		return o, fmt.Errorf("--workload-ttl is %v, want > 0", o.workloadTTL)
	case o.persistInterval <= 0:
		return o, fmt.Errorf("--persist-interval is %v, want > 0", o.persistInterval)
	}
	if err := checkTransportMode(o); err != nil {
		return o, err
	}
	return o, nil
}

// parseServerHosts splits a comma-separated list of DNS/IP SANs, trimming
// whitespace and skipping empty entries.
func parseServerHosts(raw string) []string {
	var hosts []string
	for _, h := range strings.Split(raw, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// checkTransportMode requires exactly one of: all three static TLS flags,
// --tls-auto, or --insecure. Starting without any would serve plaintext by
// accident; starting with more than one or a partial static set is a mistake
// in the manifest.
func checkTransportMode(o options) error {
	var missing []string
	for _, f := range []struct{ flag, value string }{
		{"--tls-ca", o.tls.CA},
		{"--tls-cert", o.tls.Cert},
		{"--tls-key", o.tls.Key},
	} {
		if f.value == "" {
			missing = append(missing, f.flag)
		}
	}
	anyTLS := len(missing) < 3
	switch {
	case o.insecure && o.tlsAuto:
		return errors.New("--insecure cannot be combined with --tls-auto")
	case o.insecure && anyTLS:
		return errors.New("--insecure cannot be combined with --tls-ca, --tls-cert or --tls-key")
	case o.tlsAuto && anyTLS:
		return errors.New("--tls-auto cannot be combined with --tls-ca, --tls-cert or --tls-key")
	case o.insecure:
		return nil
	case o.tlsAuto:
		switch {
		case o.dataDir == "":
			return errors.New("--tls-auto requires --data-dir to persist the Autonoma CA")
		case o.tlsLeafTTL <= 0:
			return fmt.Errorf("--tls-leaf-ttl is %v, want > 0", o.tlsLeafTTL)
		case len(parseServerHosts(o.tlsServerHosts)) == 0:
			return errors.New("--tls-server-hosts must not be empty when --tls-auto is enabled")
		case strings.TrimSpace(o.tlsSignerName) == "":
			return errors.New("--tls-signer-name must not be empty when --tls-auto is enabled")
		case strings.TrimSpace(o.tlsNamespace) == "":
			return errors.New("--tls-namespace must not be empty when --tls-auto is enabled")
		case strings.TrimSpace(o.tlsCASecret) == "":
			return errors.New("--tls-ca-secret must not be empty when --tls-auto is enabled")
		}
		return nil
	case len(missing) == 0:
		return nil
	case anyTLS:
		return fmt.Errorf("incomplete TLS configuration: missing %s (--tls-ca, --tls-cert and --tls-key are all required)", strings.Join(missing, ", "))
	default:
		return errors.New("no transport security configured: set --tls-ca, --tls-cert and --tls-key, --tls-auto, or --insecure for plaintext gRPC")
	}
}

// grpcCredentials builds the credentials of the gRPC listener from the mode
// parseFlags validated. It fails if the TLS files cannot be read now.
func grpcCredentials(o options, log *slog.Logger) (credentials.TransportCredentials, error) {
	if o.tlsAuto {
		return nil, errors.New("--tls-auto credentials are created by serveWithConfig")
	}
	if o.insecure {
		log.Warn("gRPC is served in plaintext without client authentication (--insecure)")
		return insecure.NewCredentials(), nil
	}
	cfg, err := tlsconf.ServerConfig(o.tls, tlsconf.WithLogger(log))
	if err != nil {
		return nil, fmt.Errorf("load TLS files: %w", err)
	}
	return nucleus.NewServerCredentials(cfg, log), nil
}

// run is main with an exit code.
func run(args []string) int {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)

	o, err := parseFlags(args, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nucleusd:", err)
		return 2
	}

	var (
		creds   credentials.TransportCredentials
		kube    kubernetes.Interface
		tlsAuto *tlsAutoConfig
	)
	transport := "mtls"
	switch {
	case o.tlsAuto:
		rc, err := rest.InClusterConfig()
		if err != nil {
			log.Error("in-cluster Kubernetes config required for --tls-auto", "err", err)
			return 1
		}
		cs, err := kubernetes.NewForConfig(rc)
		if err != nil {
			log.Error("create Kubernetes client", "err", err)
			return 1
		}
		kube = cs
		tlsAuto = &tlsAutoConfig{
			Hosts:           parseServerHosts(o.tlsServerHosts),
			SignerName:      strings.TrimSpace(o.tlsSignerName),
			AllowedUsername: strings.TrimSpace(o.tlsAllowedUsername),
			Namespace:       strings.TrimSpace(o.tlsNamespace),
			CASecret:        strings.TrimSpace(o.tlsCASecret),
			LeafTTL:         o.tlsLeafTTL,
		}
		transport = "mtls-auto"
	case o.insecure:
		creds, err = grpcCredentials(o, log)
		if err != nil {
			log.Error("gRPC credentials", "err", err)
			return 1
		}
		transport = "insecure"
	default:
		creds, err = grpcCredentials(o, log)
		if err != nil {
			log.Error("gRPC credentials", "err", err)
			return 1
		}
	}
	grpcLis, err := net.Listen("tcp", o.grpcListen)
	if err != nil {
		log.Error("listen for gRPC", "err", err)
		return 1
	}
	httpLis, err := net.Listen("tcp", o.httpListen)
	if err != nil {
		log.Error("listen for HTTP", "err", err)
		return 1
	}
	log.Info("nucleusd starting",
		"version", version,
		"grpc", grpcLis.Addr().String(),
		"grpc_transport", transport,
		"http", httpLis.Addr().String(),
		"flush_interval", o.flushInterval,
		"data_dir", o.dataDir,
		"workload_ttl", o.workloadTTL,
		"persist_interval", o.persistInterval,
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	cfg := serveConfig{
		flushInterval:   o.flushInterval,
		dataDir:         o.dataDir,
		workloadTTL:     o.workloadTTL,
		persistInterval: o.persistInterval,
		kube:            kube,
		tlsAuto:         tlsAuto,
	}
	if err := serveWithConfig(ctx, grpcLis, httpLis, cfg, creds, log); err != nil {
		log.Error("nucleusd failed", "err", err)
		return 1
	}
	return 0
}

type tlsAutoConfig struct {
	Hosts           []string
	SignerName      string
	AllowedUsername string
	Namespace       string
	CASecret        string
	LeafTTL         time.Duration
}

type serveConfig struct {
	flushInterval   time.Duration
	dataDir         string
	workloadTTL     time.Duration
	persistInterval time.Duration
	kube            kubernetes.Interface
	tlsAuto         *tlsAutoConfig
}

// flushDirective is the directive every new stream starts with.
func flushDirective(interval time.Duration) func() *autonomav1.NucleusDirective {
	return func() *autonomav1.NucleusDirective {
		return &autonomav1.NucleusDirective{FlushIntervalMs: uint32(interval.Milliseconds())}
	}
}

// serve runs both servers until ctx ends or one of them fails, then shuts
// both down. creds secure the gRPC listener only; the HTTP API is plaintext.
// creds must not be nil: grpc would serve plaintext for it, so plaintext has
// to be asked for with insecure.NewCredentials(). It returns the failure, or
// nil after a requested shutdown.
func serve(ctx context.Context, grpcLis, httpLis net.Listener, flush time.Duration, creds credentials.TransportCredentials, log *slog.Logger) error {
	return serveWithConfig(ctx, grpcLis, httpLis, serveConfig{
		flushInterval:   flush,
		workloadTTL:     defaultWorkloadTTL,
		persistInterval: defaultPersistInterval,
	}, creds, log)
}

func serveWithConfig(ctx context.Context, grpcLis, httpLis net.Listener, cfg serveConfig, creds credentials.TransportCredentials, log *slog.Logger) error {
	if cfg.tlsAuto != nil {
		if cfg.kube == nil {
			return errors.New("--tls-auto requires a Kubernetes client")
		}
		if cfg.dataDir == "" {
			return errors.New("--tls-auto requires --data-dir to persist the Autonoma CA")
		}
		if len(cfg.tlsAuto.Hosts) == 0 {
			return errors.New("--tls-auto requires at least one server host")
		}
		if cfg.tlsAuto.LeafTTL <= 0 {
			return fmt.Errorf("--tls-auto leaf TTL is %v, want > 0", cfg.tlsAuto.LeafTTL)
		}
		ca, err := certrot.LoadOrCreateCA(cfg.dataDir, certrot.DefaultCATTL, nil)
		if err != nil {
			return fmt.Errorf("load or create Autonoma CA: %w", err)
		}
		if err := certrot.PublishCASecret(ctx, cfg.kube, cfg.tlsAuto.Namespace, cfg.tlsAuto.CASecret, ca.CertPEM); err != nil {
			return fmt.Errorf("publish CA secret: %w", err)
		}
		rotator, err := certrot.NewServerRotator(ca, cfg.tlsAuto.Hosts, cfg.tlsAuto.LeafTTL, certrot.WithLogger(log))
		if err != nil {
			return fmt.Errorf("create server certificate rotator: %w", err)
		}
		signer := certrot.NewCSRSigner(cfg.kube, ca, certrot.SignerConfig{
			SignerName:      cfg.tlsAuto.SignerName,
			AllowedUsername: cfg.tlsAuto.AllowedUsername,
			LeafTTL:         cfg.tlsAuto.LeafTTL,
			Logger:          log,
		})
		rotCtx, rotCancel := context.WithCancel(ctx)
		var rotWG sync.WaitGroup
		rotWG.Go(func() { rotator.Run(rotCtx) })
		rotWG.Go(func() {
			if err := signer.Run(rotCtx); err != nil {
				log.Error("CSR signer stopped", "err", err)
			}
		})
		defer func() {
			rotCancel()
			rotWG.Wait()
		}()
		creds = nucleus.NewServerCredentials(rotator.TLSConfig(), log)
		log.Info("automatic mTLS enabled",
			"ca_secret", cfg.tlsAuto.Namespace+"/"+cfg.tlsAuto.CASecret,
			"signer", cfg.tlsAuto.SignerName,
			"allowed_username", cfg.tlsAuto.AllowedUsername,
			"hosts", cfg.tlsAuto.Hosts,
			"leaf_ttl", cfg.tlsAuto.LeafTTL,
		)
	} else if creds == nil {
		return errors.New("no gRPC transport credentials: pass insecure.NewCredentials() to serve plaintext on purpose")
	}
	store := nucleus.NewStore(time.Now, nucleus.WithWorkloadTTL(cfg.workloadTTL))

	var (
		persist    *nucleus.Persistence
		syncCancel context.CancelFunc
		syncDone   chan struct{}
	)
	if cfg.dataDir != "" {
		var err error
		persist, err = nucleus.OpenPersistence(cfg.dataDir)
		if err != nil {
			return fmt.Errorf("open persistence: %w", err)
		}
		if err := persist.LoadInto(store); err != nil {
			_ = persist.Close()
			return fmt.Errorf("load persistence: %w", err)
		}
		log.Info("loaded persisted state from sqlite", "path", persist.Path(), "workloads", store.WorkloadCount(), "nodes", len(store.Nodes()))
		var syncCtx context.Context
		syncCtx, syncCancel = context.WithCancel(context.Background())
		syncDone = make(chan struct{})
		go func() {
			defer close(syncDone)
			persist.Run(syncCtx, store, cfg.persistInterval, log)
		}()
	}

	grpcSrv := grpc.NewServer(append(nucleus.ServerOptions(), grpc.Creds(creds))...)
	autonomav1.RegisterNucleusIngressServer(grpcSrv, nucleus.NewGRPCServer(store, flushDirective(cfg.flushInterval)))
	httpSrv := &http.Server{
		Handler:           nucleus.NewHTTPHandler(store, prometheus.NewRegistry()),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	log.Info("HTTP API is served in plaintext: it is read-only and in-cluster", "http", httpLis.Addr().String())

	errc := make(chan error, 2)
	go func() { errc <- wrap("gRPC server", grpcSrv.Serve(grpcLis)) }()
	go func() { errc <- wrap("HTTP server", httpSrv.Serve(httpLis)) }()

	var failure error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case failure = <-errc:
	}

	var wg sync.WaitGroup
	wg.Go(func() { stopGRPC(grpcSrv, shutdownGrace) })
	wg.Go(func() {
		sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := httpSrv.Shutdown(sctx); err != nil {
			log.Warn("HTTP shutdown", "err", err)
			_ = httpSrv.Close()
		}
	})
	wg.Wait()

	if persist != nil {
		syncCancel()
		<-syncDone
		if err := persist.Sync(store); err != nil {
			log.Error("final sqlite sync failed", "path", persist.Path(), "err", err)
			if failure == nil {
				failure = fmt.Errorf("final sqlite sync: %w", err)
			}
		}
		if err := persist.Close(); err != nil {
			log.Error("sqlite close failed", "path", persist.Path(), "err", err)
			if failure == nil {
				failure = fmt.Errorf("sqlite close: %w", err)
			}
		}
	}
	return failure
}

// wrap names the server in a Serve error. A nil error stays nil.
func wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}

// stopGRPC stops srv gracefully, letting in-flight RPCs finish, and cuts
// whatever is left after grace. The receptord streams never end on their
// own, so in practice this waits the full grace.
func stopGRPC(srv *grpc.Server, grace time.Duration) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		srv.Stop()
		<-done
	}
}
