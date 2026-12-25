// Command receptord is the node agent: it loads the eBPF sensors and streams
// per-window telemetry batches to nucleusd.
//
// The stream is mutually authenticated TLS 1.3: receptord verifies nucleusd's
// certificate against the CA given with --tls-ca and presents its own
// certificate. Plaintext is available only with an explicit --insecure.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/agent"
	"github.com/ardikabs/projectautonoma/internal/certrot"
	"github.com/ardikabs/projectautonoma/internal/tlsconf"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// hostCgroupRoot is where the DaemonSet mounts the host's /sys/fs/cgroup.
const hostCgroupRoot = "/host/sys/fs/cgroup"

func main() {
	os.Exit(run(os.Args[1:]))
}

// env is what flag defaults are derived from; tests replace it.
type env struct {
	getenv   func(string) string
	hostname func() (string, error)
	isDir    func(string) bool
	stderr   io.Writer
}

func osEnv() env {
	return env{
		getenv:   os.Getenv,
		hostname: os.Hostname,
		isDir: func(p string) bool {
			fi, err := os.Stat(p)
			return err == nil && fi.IsDir()
		},
		stderr: os.Stderr,
	}
}

// options is the parsed command line.
type options struct {
	cfg agent.Config
	// kube is "auto" (in-cluster config when present, else none) or "none".
	kube string
}

// parseFlags parses args. It returns flag.ErrHelp for -h.
func parseFlags(args []string, e env) (options, error) {
	var o options
	fs := flag.NewFlagSet("receptord", flag.ContinueOnError)
	fs.SetOutput(e.stderr)

	defaultNode := e.getenv("NODE_NAME")
	if defaultNode == "" {
		defaultNode, _ = e.hostname()
	}
	defaultRoot := "/sys/fs/cgroup"
	if e.isDir(hostCgroupRoot) {
		defaultRoot = hostCgroupRoot
	}

	fs.StringVar(&o.cfg.NucleusAddr, "nucleus", "", "nucleusd gRPC address, host:port (required)")
	fs.StringVar(&o.cfg.NodeName, "node-name", defaultNode, "node name stamped on batches (default $NODE_NAME, else the hostname)")
	fs.StringVar(&o.cfg.CgroupRoot, "cgroup-root", defaultRoot, "cgroup v2 mount point")
	fs.DurationVar(&o.cfg.FlushInterval, "flush-interval", agent.DefaultFlushInterval, "harvest interval, clamped to 100ms..10s")
	var (
		tlsFiles      tlsconf.Files
		tlsCSR        bool
		tlsSignerName string
		tlsNamespace  string
		tlsCASecret   string
		tlsLeafTTL    time.Duration
	)
	fs.StringVar(&tlsFiles.CA, "tls-ca", "", "PEM file with the CA that signs the nucleusd server certificate (optional CA override with --tls-csr)")
	fs.StringVar(&tlsFiles.Cert, "tls-cert", "", "PEM file with the receptord client certificate chain")
	fs.StringVar(&tlsFiles.Key, "tls-key", "", "PEM file with the private key of --tls-cert")
	fs.StringVar(&o.cfg.ServerName, "tls-server-name", agent.DefaultServerName, "name the nucleusd certificate must carry")
	fs.BoolVar(&tlsCSR, "tls-csr", false, "kubelet-style CSR auto-rotation via Kubernetes certificates.k8s.io/v1 (in-memory per-node key, auto-rotates at 70%..80% lifetime)")
	fs.StringVar(&tlsSignerName, "tls-signer-name", certrot.DefaultSignerName, "certificates.k8s.io/v1 signerName requested with --tls-csr")
	fs.StringVar(&tlsNamespace, "tls-namespace", certrot.DefaultNamespace, "namespace holding --tls-ca-secret when --tls-csr is enabled")
	fs.StringVar(&tlsCASecret, "tls-ca-secret", certrot.DefaultCASecretName, "Secret name holding ca.crt when --tls-csr is enabled")
	fs.DurationVar(&tlsLeafTTL, "tls-leaf-ttl", certrot.DefaultLeafTTL, "desired client certificate lifetime with --tls-csr (must be > 0)")
	fs.BoolVar(&o.cfg.Insecure, "insecure", false, "stream plaintext gRPC without authentication (development only; excludes --tls-*)")
	fs.Uint64Var(&o.cfg.FlowMapMemBudget, "flow-map-mem-budget", agent.DefaultFlowMapMemBudget,
		"memory budget in bytes of the two flow maps together; sizes them to min(32768, budget / (144 B × possible CPUs)) entries, at least 1024")
	fs.StringVar(&o.cfg.HealthListen, "health-listen", ":9090",
		"address of the plain-HTTP /healthz (liveness) and /readyz (readiness) endpoints; empty disables them")
	fs.StringVar(&o.cfg.DiagSocket, "diag-socket", "",
		"optional local read-only Unix domain socket path for receptorctl (e.g. /run/autonoma/receptord.sock); empty disables it")
	var ratelimitRate, ratelimitBurst uint64
	fs.Uint64Var(&ratelimitRate, "ratelimit-rate", uint64(abi.DefaultRatelimitRatePerSec),
		"per-CPU precursor event refill rate per second (FR-2.5; 0 uses default)")
	fs.Uint64Var(&ratelimitBurst, "ratelimit-burst", uint64(abi.DefaultRatelimitBurst),
		"per-CPU precursor token-bucket burst size (FR-2.5; 0 uses default)")
	fs.StringVar(&o.kube, "kube", "auto", `pod metadata source: "auto" (in-cluster config if present) or "none"`)
	if err := fs.Parse(args); err != nil {
		return o, err
	}

	modeErr := checkTransportMode(tlsFiles, tlsCSR, o.cfg.Insecure)
	switch {
	case fs.NArg() > 0:
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case o.cfg.NucleusAddr == "":
		return o, errors.New("--nucleus is required")
	case modeErr != nil:
		return o, modeErr
	case !o.cfg.Insecure && o.cfg.ServerName == "":
		return o, errors.New("--tls-server-name must not be empty")
	case tlsCSR && o.kube != "auto":
		return o, errors.New("--tls-csr requires --kube=auto")
	case tlsCSR && tlsLeafTTL <= 0:
		return o, fmt.Errorf("--tls-leaf-ttl is %v, want > 0", tlsLeafTTL)
	case o.kube != "auto" && o.kube != "none":
		return o, fmt.Errorf(`--kube is %q, want "auto" or "none"`, o.kube)
	case o.cfg.FlowMapMemBudget == 0:
		return o, errors.New("--flow-map-mem-budget must be positive")
	case ratelimitRate > math.MaxUint32:
		return o, fmt.Errorf("--ratelimit-rate %d exceeds maximum uint32 (%d)", ratelimitRate, uint64(math.MaxUint32))
	case ratelimitBurst > math.MaxUint32:
		return o, fmt.Errorf("--ratelimit-burst %d exceeds maximum uint32 (%d)", ratelimitBurst, uint64(math.MaxUint32))
	}
	o.cfg.RatelimitRatePerSec = uint32(ratelimitRate)
	o.cfg.RatelimitBurst = uint32(ratelimitBurst)
	switch {
	case o.cfg.Insecure:
	case tlsCSR:
		o.cfg.TLSCSR = &certrot.ClientConfig{
			NodeName:     o.cfg.NodeName,
			ServerName:   o.cfg.ServerName,
			SignerName:   tlsSignerName,
			Namespace:    tlsNamespace,
			CASecretName: tlsCASecret,
			CAFile:       tlsFiles.CA,
			LeafTTL:      tlsLeafTTL,
		}
	default:
		o.cfg.TLS = &tlsFiles
	}
	o.cfg.Version = version
	return o, nil
}

// checkTransportMode requires exactly one of: all three static TLS flags,
// --tls-csr (optionally with --tls-ca), or --insecure. Starting without any
// would stream plaintext by accident; starting with conflicting modes or a
// partial static set is a mistake in the manifest.
func checkTransportMode(f tlsconf.Files, tlsCSR, insecure bool) error {
	var missing []string
	for _, p := range []struct{ flag, value string }{
		{"--tls-ca", f.CA},
		{"--tls-cert", f.Cert},
		{"--tls-key", f.Key},
	} {
		if p.value == "" {
			missing = append(missing, p.flag)
		}
	}
	anyTLS := len(missing) < 3
	anyKeyPair := f.Cert != "" || f.Key != ""
	switch {
	case insecure && tlsCSR:
		return errors.New("--insecure cannot be combined with --tls-csr")
	case insecure && anyTLS:
		return errors.New("--insecure cannot be combined with --tls-ca, --tls-cert or --tls-key")
	case tlsCSR && anyKeyPair:
		return errors.New("--tls-csr cannot be combined with --tls-cert or --tls-key")
	case insecure:
		return nil
	case tlsCSR:
		return nil
	case len(missing) == 0:
		return nil
	case anyTLS:
		return fmt.Errorf("incomplete TLS configuration: missing %s (--tls-ca, --tls-cert and --tls-key are all required)", strings.Join(missing, ", "))
	default:
		return errors.New("no transport security configured: set --tls-ca, --tls-cert and --tls-key, --tls-csr, or --insecure for plaintext gRPC")
	}
}

// run is main with an exit code.
func run(args []string) int {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)

	o, err := parseFlags(args, osEnv())
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "receptord:", err)
		return 2
	}

	if o.kube == "auto" {
		rc, err := rest.InClusterConfig()
		if err != nil {
			log.Info("no in-cluster Kubernetes config", "reason", err)
		} else {
			cs, err := kubernetes.NewForConfig(rc)
			if err != nil {
				log.Error("create Kubernetes client", "err", err)
				return 1
			}
			o.cfg.Kube = cs
		}
	}
	o.cfg.Logger = log

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := agent.Run(ctx, o.cfg); err != nil {
		log.Error("receptord failed", "err", err)
		return 1
	}
	return 0
}
