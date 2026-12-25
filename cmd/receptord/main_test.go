package main

import (
	"errors"
	"flag"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/agent"
	"github.com/ardikabs/projectautonoma/internal/certrot"
	"github.com/ardikabs/projectautonoma/internal/tlsconf"
)

// testEnv is an environment where $NODE_NAME is node, the hostname is host
// and only the paths in dirs exist.
func testEnv(node string, dirs ...string) env {
	return env{
		getenv:   func(k string) string { return map[string]string{"NODE_NAME": node}[k] },
		hostname: func() (string, error) { return "host", nil },
		isDir: func(p string) bool {
			for _, d := range dirs {
				if d == p {
					return true
				}
			}
			return false
		},
		stderr: io.Discard,
	}
}

func TestParseFlagsDefaults(t *testing.T) {
	o, err := parseFlags([]string{"--nucleus=nucleusd:7070", "--insecure"}, testEnv("node-a", "/host/sys/fs/cgroup"))
	if err != nil {
		t.Fatal(err)
	}
	if o.cfg.NucleusAddr != "nucleusd:7070" || !o.cfg.Insecure || o.cfg.TLS != nil || o.cfg.TLSCSR != nil {
		t.Errorf("nucleus %q insecure %v TLS %v TLSCSR %v", o.cfg.NucleusAddr, o.cfg.Insecure, o.cfg.TLS, o.cfg.TLSCSR)
	}
	if o.cfg.NodeName != "node-a" {
		t.Errorf("node name %q, want $NODE_NAME", o.cfg.NodeName)
	}
	if o.cfg.CgroupRoot != "/host/sys/fs/cgroup" {
		t.Errorf("cgroup root %q, want the host mount", o.cfg.CgroupRoot)
	}
	if o.cfg.FlushInterval != 500*time.Millisecond {
		t.Errorf("flush interval %v", o.cfg.FlushInterval)
	}
	if o.kube != "auto" {
		t.Errorf("kube %q, want auto", o.kube)
	}
	if o.cfg.FlowMapMemBudget != 128<<20 {
		t.Errorf("flow map budget %d, want 128 MiB", o.cfg.FlowMapMemBudget)
	}
	if o.cfg.HealthListen != ":9090" {
		t.Errorf("health listen %q, want :9090", o.cfg.HealthListen)
	}
	if o.cfg.DiagSocket != "" {
		t.Errorf("diag socket %q, want empty", o.cfg.DiagSocket)
	}
	if o.cfg.RatelimitRatePerSec != abi.DefaultRatelimitRatePerSec {
		t.Errorf("ratelimit rate %d, want %d", o.cfg.RatelimitRatePerSec, abi.DefaultRatelimitRatePerSec)
	}
	if o.cfg.RatelimitBurst != abi.DefaultRatelimitBurst {
		t.Errorf("ratelimit burst %d, want %d", o.cfg.RatelimitBurst, abi.DefaultRatelimitBurst)
	}
}

func TestParseFlagsRatelimitAndDiagSocket(t *testing.T) {
	o, err := parseFlags([]string{
		"--nucleus=n:1", "--insecure",
		"--ratelimit-rate=5000",
		"--ratelimit-burst=512",
		"--diag-socket=/run/autonoma/receptord.sock",
	}, testEnv("n"))
	if err != nil {
		t.Fatalf("valid flags: %v", err)
	}
	if o.cfg.RatelimitRatePerSec != 5000 || o.cfg.RatelimitBurst != 512 {
		t.Errorf("ratelimit = (%d, %d), want (5000, 512)", o.cfg.RatelimitRatePerSec, o.cfg.RatelimitBurst)
	}
	if o.cfg.DiagSocket != "/run/autonoma/receptord.sock" {
		t.Errorf("diag socket = %q, want /run/autonoma/receptord.sock", o.cfg.DiagSocket)
	}

	// Zero and MaxUint32 are valid boundaries.
	o, err = parseFlags([]string{
		"--nucleus=n:1", "--insecure",
		"--ratelimit-rate=0",
		"--ratelimit-burst=" + strconv.FormatUint(math.MaxUint32, 10),
		"--diag-socket=",
	}, testEnv("n"))
	if err != nil {
		t.Fatalf("boundary flags: %v", err)
	}
	if o.cfg.RatelimitRatePerSec != 0 || o.cfg.RatelimitBurst != math.MaxUint32 || o.cfg.DiagSocket != "" {
		t.Errorf("boundary got rate=%d burst=%d sock=%q", o.cfg.RatelimitRatePerSec, o.cfg.RatelimitBurst, o.cfg.DiagSocket)
	}

	// 1<<32 must be rejected for both ratelimit flags.
	overflow := strconv.FormatUint(1<<32, 10)
	for _, tc := range []struct {
		name string
		arg  string
		want string
	}{
		{"rate overflow", "--ratelimit-rate=" + overflow, "--ratelimit-rate"},
		{"burst overflow", "--ratelimit-burst=" + overflow, "--ratelimit-burst"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFlags([]string{"--nucleus=n:1", "--insecure", tc.arg}, testEnv("n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseFlags(%s) = %v, want error containing %q", tc.arg, err, tc.want)
			}
		})
	}
}

func TestParseFlagsHealthListen(t *testing.T) {
	for _, tc := range []struct{ arg, want string }{
		{"--health-listen=", ""}, // disables the endpoints
		{"--health-listen=127.0.0.1:8081", "127.0.0.1:8081"},
	} {
		o, err := parseFlags([]string{"--nucleus=n:1", "--insecure", tc.arg}, testEnv("n"))
		if err != nil {
			t.Fatalf("%s: %v", tc.arg, err)
		}
		if o.cfg.HealthListen != tc.want {
			t.Errorf("%s: health listen %q, want %q", tc.arg, o.cfg.HealthListen, tc.want)
		}
	}
}

func TestParseFlagsFallbacks(t *testing.T) {
	o, err := parseFlags([]string{"--nucleus=n:1", "--insecure", "--kube=none", "--flush-interval=2s", "--flow-map-mem-budget=1048576"}, testEnv(""))
	if err != nil {
		t.Fatal(err)
	}
	if o.cfg.NodeName != "host" {
		t.Errorf("node name %q, want the hostname", o.cfg.NodeName)
	}
	if o.cfg.CgroupRoot != "/sys/fs/cgroup" {
		t.Errorf("cgroup root %q, want /sys/fs/cgroup", o.cfg.CgroupRoot)
	}
	if o.cfg.FlushInterval != 2*time.Second || o.kube != "none" {
		t.Errorf("flush interval %v kube %q", o.cfg.FlushInterval, o.kube)
	}
	if o.cfg.FlowMapMemBudget != 1<<20 {
		t.Errorf("flow map budget %d, want 1048576", o.cfg.FlowMapMemBudget)
	}
}

func TestParseFlagsRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"NoTransportMode", []string{"--nucleus=n:1"}, "--insecure"},
		{"InsecureFalse", []string{"--nucleus=n:1", "--insecure=false"}, "--tls-ca"},
		{"NoNucleus", []string{"--insecure"}, "--nucleus is required"},
		{"BadKube", []string{"--nucleus=n:1", "--insecure", "--kube=sometimes"}, "--kube"},
		{"Positional", []string{"--nucleus=n:1", "--insecure", "extra"}, "unexpected argument"},
		{"ZeroFlowBudget", []string{"--nucleus=n:1", "--insecure", "--flow-map-mem-budget=0"}, "--flow-map-mem-budget"},
		{"NegativeFlowBudget", []string{"--nucleus=n:1", "--insecure", "--flow-map-mem-budget=-1"}, "flow-map-mem-budget"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFlags(tc.args, testEnv("n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseFlags(%q) = %v, want an error containing %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestParseFlagsHelp(t *testing.T) {
	if _, err := parseFlags([]string{"-h"}, testEnv("n")); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("parseFlags(-h) = %v, want flag.ErrHelp", err)
	}
}

func TestParseFlagsTransportMode(t *testing.T) {
	tlsFlags := []string{"--tls-ca=/tls/ca.crt", "--tls-cert=/tls/tls.crt", "--tls-key=/tls/tls.key"}
	nucleus := "--nucleus=nucleusd:7443"

	t.Run("complete TLS", func(t *testing.T) {
		o, err := parseFlags(append([]string{nucleus}, tlsFlags...), testEnv("n"))
		if err != nil {
			t.Fatal(err)
		}
		want := tlsconf.Files{CA: "/tls/ca.crt", Cert: "/tls/tls.crt", Key: "/tls/tls.key"}
		if o.cfg.Insecure || o.cfg.TLS == nil || *o.cfg.TLS != want {
			t.Errorf("insecure %v TLS %+v, want insecure=false and TLS files %+v", o.cfg.Insecure, o.cfg.TLS, want)
		}
		if o.cfg.ServerName != agent.DefaultServerName || agent.DefaultServerName != "nucleusd.autonoma-system.svc" {
			t.Errorf("server name %q, want the default nucleusd.autonoma-system.svc", o.cfg.ServerName)
		}
	})
	t.Run("server name override", func(t *testing.T) {
		o, err := parseFlags(append([]string{nucleus, "--tls-server-name=nucleusd.example.svc"}, tlsFlags...), testEnv("n"))
		if err != nil {
			t.Fatal(err)
		}
		if o.cfg.ServerName != "nucleusd.example.svc" {
			t.Errorf("server name %q, want the override", o.cfg.ServerName)
		}
	})
	t.Run("insecure", func(t *testing.T) {
		o, err := parseFlags([]string{nucleus, "--insecure"}, testEnv("n"))
		if err != nil {
			t.Fatal(err)
		}
		if !o.cfg.Insecure || o.cfg.TLS != nil || o.cfg.TLSCSR != nil {
			t.Errorf("insecure %v TLS %+v TLSCSR %+v, want insecure=true and no TLS config", o.cfg.Insecure, o.cfg.TLS, o.cfg.TLSCSR)
		}
	})
	t.Run("tls-csr default", func(t *testing.T) {
		o, err := parseFlags([]string{nucleus, "--tls-csr"}, testEnv("node-a"))
		if err != nil {
			t.Fatal(err)
		}
		if o.cfg.Insecure || o.cfg.TLS != nil || o.cfg.TLSCSR == nil {
			t.Fatalf("insecure %v TLS %+v TLSCSR %+v, want TLSCSR only", o.cfg.Insecure, o.cfg.TLS, o.cfg.TLSCSR)
		}
		if o.cfg.TLSCSR.NodeName != "node-a" ||
			o.cfg.TLSCSR.ServerName != agent.DefaultServerName ||
			o.cfg.TLSCSR.SignerName != certrot.DefaultSignerName ||
			o.cfg.TLSCSR.Namespace != certrot.DefaultNamespace ||
			o.cfg.TLSCSR.CASecretName != certrot.DefaultCASecretName ||
			o.cfg.TLSCSR.CAFile != "" ||
			o.cfg.TLSCSR.LeafTTL != certrot.DefaultLeafTTL {
			t.Errorf("TLSCSR = %+v", o.cfg.TLSCSR)
		}
	})
	t.Run("tls-csr with optional --tls-ca and overrides", func(t *testing.T) {
		o, err := parseFlags([]string{
			nucleus, "--tls-csr",
			"--tls-ca=/tls/ca.crt",
			"--tls-signer-name=example.dev/client",
			"--tls-namespace=custom-ns",
			"--tls-ca-secret=custom-ca",
			"--tls-leaf-ttl=12h",
		}, testEnv("node-a"))
		if err != nil {
			t.Fatal(err)
		}
		if o.cfg.TLSCSR == nil ||
			o.cfg.TLSCSR.CAFile != "/tls/ca.crt" ||
			o.cfg.TLSCSR.SignerName != "example.dev/client" ||
			o.cfg.TLSCSR.Namespace != "custom-ns" ||
			o.cfg.TLSCSR.CASecretName != "custom-ca" ||
			o.cfg.TLSCSR.LeafTTL != 12*time.Hour {
			t.Errorf("TLSCSR = %+v", o.cfg.TLSCSR)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
		want []string // every string must be in the error
	}{
		{"neither", nil, []string{"--tls-ca", "--tls-cert", "--tls-key", "--insecure"}},
		{"insecure and complete TLS", append([]string{"--insecure"}, tlsFlags...), []string{"--insecure", "cannot be combined"}},
		{"insecure and --tls-ca only", []string{"--insecure", "--tls-ca=/tls/ca.crt"}, []string{"--insecure", "cannot be combined"}},
		{"insecure=true spelled out and --tls-key only", []string{"--insecure=true", "--tls-key=/tls/tls.key"}, []string{"--insecure", "cannot be combined"}},
		{"tls-csr and --kube=none", []string{"--tls-csr", "--kube=none"}, []string{"--tls-csr", "--kube=auto"}},
		{"tls-csr and --insecure", []string{"--tls-csr", "--insecure"}, []string{"--insecure", "--tls-csr"}},
		{"tls-csr and --tls-cert", []string{"--tls-csr", "--tls-cert=/tls/tls.crt"}, []string{"--tls-csr", "--tls-cert"}},
		{"tls-csr and --tls-key", []string{"--tls-csr", "--tls-key=/tls/tls.key"}, []string{"--tls-csr", "--tls-key"}},
		{"tls-csr and empty --tls-server-name", []string{"--tls-csr", "--tls-server-name="}, []string{"--tls-server-name"}},
		{"tls-csr and zero --tls-leaf-ttl", []string{"--tls-csr", "--tls-leaf-ttl=0"}, []string{"--tls-leaf-ttl"}},
		{"tls-csr and negative --tls-leaf-ttl", []string{"--tls-csr", "--tls-leaf-ttl=-1m"}, []string{"--tls-leaf-ttl"}},
		{"--tls-ca only", tlsFlags[:1], []string{"incomplete", "--tls-cert", "--tls-key"}},
		{"--tls-cert only", tlsFlags[1:2], []string{"incomplete", "--tls-ca", "--tls-key"}},
		{"--tls-key only", tlsFlags[2:], []string{"incomplete", "--tls-ca", "--tls-cert"}},
		{"no --tls-key", tlsFlags[:2], []string{"incomplete", "--tls-key"}},
		{"no --tls-cert", []string{tlsFlags[0], tlsFlags[2]}, []string{"incomplete", "--tls-cert"}},
		{"no --tls-ca", tlsFlags[1:], []string{"incomplete", "--tls-ca"}},
		{"empty --tls-key value", []string{tlsFlags[0], tlsFlags[1], "--tls-key="}, []string{"incomplete", "--tls-key"}},
		{"insecure=false and nothing else", []string{"--insecure=false"}, []string{"--tls-ca", "--insecure"}},
		{"empty --tls-server-name", append([]string{"--tls-server-name="}, tlsFlags...), []string{"--tls-server-name"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFlags(append([]string{nucleus}, tc.args...), testEnv("n"))
			if err == nil {
				t.Fatal("got nil error, want a startup error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}

// A mode error is a flag error: exit 2, before anything is loaded.
func TestRunTransportModeErrorExitsWithUsageCode(t *testing.T) {
	for _, args := range [][]string{
		{"--nucleus=n:1"},
		{"--nucleus=n:1", "--insecure", "--tls-ca=/x"},
		{"--nucleus=n:1", "--tls-ca=/x"},
		{"--nucleus=n:1", "--tls-csr", "--kube=none"},
	} {
		if code := run(args); code != 2 {
			t.Errorf("run(%v) = %d, want 2", args, code)
		}
	}
}

// manifestArgs returns the items of the single `args:` list in a manifest,
// without a YAML parser (the module has no direct YAML dependency): the list
// items are the "- value" lines indented deeper than "args:", comments and
// blank lines skipped. It fails on a manifest with no list or with several, so
// a restructured manifest breaks this test instead of being misread.
func manifestArgs(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	indent := func(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }
	var args []string
	lists := 0
	argsIndent := -1
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "args:":
			lists++
			argsIndent = indent(line)
		case argsIndent < 0 || trimmed == "" || strings.HasPrefix(trimmed, "#"):
			// before the list, or filler inside it
		case indent(line) > argsIndent && strings.HasPrefix(trimmed, "- "):
			args = append(args, strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"'`))
		default:
			argsIndent = -1 // the list ended
		}
	}
	if lists != 1 {
		t.Fatalf("%s has %d args: lists, want exactly 1", path, lists)
	}
	return args
}

// The default manifest must keep starting receptord: its args have to satisfy
// the transport mode rules. Until the mTLS manifests land that means
// --insecure; once they do, this test follows them to the TLS flags.
func TestDeployManifestArgsAreAccepted(t *testing.T) {
	args := manifestArgs(t, "../../deploy/k8s/base/receptord.yaml")
	if len(args) == 0 {
		t.Fatal("found no container args in deploy/k8s/base/receptord.yaml")
	}
	o, err := parseFlags(args, testEnv("n"))
	if err != nil {
		t.Fatalf("parseFlags(%q) = %v: receptord would exit 2 in the cluster", args, err)
	}
	if o.cfg.NucleusAddr != "nucleusd.autonoma-system.svc:7443" {
		t.Errorf("nucleus address %q, want the nucleusd Service", o.cfg.NucleusAddr)
	}
	if !o.cfg.Insecure && o.cfg.TLS == nil && o.cfg.TLSCSR == nil {
		t.Errorf("options %+v: neither --insecure, --tls-csr nor TLS files", o.cfg)
	}
	// The probes target the container port "health", 9090: the flag the
	// manifest passes has to listen there.
	if o.cfg.HealthListen != ":9090" {
		t.Errorf("health listen %q, want :9090 (the container port of the probes)", o.cfg.HealthListen)
	}
	raw, err := os.ReadFile("../../deploy/k8s/base/receptord.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "containerPort: 9090") {
		t.Error("deploy/k8s/base/receptord.yaml declares no containerPort 9090 for the health probes")
	}
}
