// Package agent runs receptord: it loads the sensors into the kernel,
// harvests them once per flush interval into ReceptorTelemetryBatch messages
// and streams those to nucleusd, applying the directives nucleusd answers
// with (SRS FR-3.3, FR-4.1, FR-4.2, NFR-2, NFR-3).
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/proto"
	"k8s.io/client-go/kubernetes"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/batch"
	"github.com/ardikabs/projectautonoma/internal/bpfload"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
	"github.com/ardikabs/projectautonoma/internal/certrot"
	"github.com/ardikabs/projectautonoma/internal/cgroups"
	"github.com/ardikabs/projectautonoma/internal/diag"
	"github.com/ardikabs/projectautonoma/internal/harvest"
	"github.com/ardikabs/projectautonoma/internal/kernlayout"
	"github.com/ardikabs/projectautonoma/internal/podmeta"
	"github.com/ardikabs/projectautonoma/internal/tlsconf"
	"github.com/ardikabs/projectautonoma/internal/transport"
)

// Flush interval bounds (plan "Defaults"): a configured or directed interval
// is clamped to [MinFlushInterval, MaxFlushInterval].
const (
	DefaultFlushInterval = 500 * time.Millisecond
	MinFlushInterval     = 100 * time.Millisecond
	MaxFlushInterval     = 10 * time.Second
)

const (
	// queueCapacity is the number of batches held while nucleusd is
	// unreachable; the oldest is dropped beyond it.
	queueCapacity = 64
	// podSyncTimeout bounds the wait for the first pod list.
	podSyncTimeout = 30 * time.Second
)

// OptionalPrefixes name the optional fentry/fexit trampoline program groups:
// a kernel that cannot attach trampolines (arm64 below 6.4) runs with the
// required tp_btf sensors only. bpfload matches by prefix. Every production
// program that is not tp_btf must match one (TestProductionProgramSet).
var OptionalPrefixes = []string{"udp_", "tcp_v4_", "tcp_v6_", "tcp_sendmsg", "tcp_conn_"}

// instantiate loads and attaches the sensors. Tests replace it to load them
// as a kernel that cannot attach fentry programs would.
var instantiate = bpfload.InstantiateWith

// DefaultServerName is the name receptord expects in nucleusd's certificate
// when Config.ServerName is empty: the in-cluster DNS name of its Service.
const DefaultServerName = "nucleusd.autonoma-system.svc"

// ErrTransportMode is returned when Config does not pick exactly one way to
// reach nucleusd: complete TLS files (mTLS, SRS FR-4.1) or Insecure. Neither,
// both, and a partial set of TLS files all wrap it.
var ErrTransportMode = errors.New("transport security is not configured correctly")

// Config configures Run.
type Config struct {
	// NucleusAddr is the gRPC target of nucleusd, e.g. host:port.
	NucleusAddr string
	// NodeName is stamped on every batch and selects the pods to watch.
	NodeName string
	// CgroupRoot is the cgroup v2 mount point, e.g. /host/sys/fs/cgroup.
	CgroupRoot string
	// FlushInterval is the initial harvest cadence; 0 means
	// DefaultFlushInterval. It is clamped to MinFlushInterval..MaxFlushInterval.
	FlushInterval time.Duration
	// TLS holds the CA, certificate and key for mutual TLS to nucleusd: the CA
	// verifies nucleusd's certificate, the pair is receptord's own. All three
	// must be set. Exactly one of TLS, TLSCSR and Insecure must be set.
	TLS *tlsconf.Files
	// TLSCSR enables kubelet-style automatic client certificate rotation via
	// the Kubernetes certificates.k8s.io/v1 CSR API (in-memory ECDSA P-256 key,
	// auto-rotated at 70%..80% lifetime). Exactly one of TLS, TLSCSR and
	// Insecure must be set. Requires Kube to be non-nil.
	TLSCSR *certrot.ClientConfig
	// ServerName is the name nucleusd's certificate must carry; empty means
	// DefaultServerName. It is only used with TLS and TLSCSR.
	ServerName string
	// Insecure streams plaintext, unauthenticated gRPC. It acknowledges that
	// choice and excludes TLS and TLSCSR.
	Insecure bool
	// FlowMapMemBudget is the memory budget in bytes of the two epoch flow
	// maps together (SRS NFR-4); 0 means DefaultFlowMapMemBudget. The maps
	// get min(32768, floor(budget / (2 × 72 B × possible CPUs))) entries
	// each, at least MinFlowMapEntries.
	FlowMapMemBudget uint64
	// Kube is the client for pod metadata. nil runs without it
	// (podmeta.Static{}), as on a host without Kubernetes.
	Kube kubernetes.Interface
	// Version is stamped as receptord_version; empty means "dev".
	Version string
	// HealthListen is the address of the plain-HTTP /healthz (liveness) and
	// /readyz (readiness) endpoints, e.g. ":9090". Empty disables them. The
	// server starts before the pod cache syncs and the sensors load, and
	// serves until Run returns.
	HealthListen string
	// DiagSocket is the optional local read-only Unix domain socket path
	// (FR-4.3), e.g. /run/autonoma/receptord.sock. Empty disables it.
	DiagSocket string
	// RatelimitRatePerSec is the per-CPU precursor event refill rate (FR-2.5).
	// 0 uses abi.DefaultRatelimitRatePerSec (2000/s/CPU).
	RatelimitRatePerSec uint32
	// RatelimitBurst is the per-CPU precursor token-bucket burst size (FR-2.5).
	// 0 uses abi.DefaultRatelimitBurst (256).
	RatelimitBurst uint32
	// Logger receives the agent's logs; nil means slog.Default().
	Logger *slog.Logger
}

// Run loads the sensors and streams one batch per flush interval to
// cfg.NucleusAddr until ctx ends, then detaches everything and returns nil.
// It returns an error when the transport is misconfigured or the health
// address cannot be bound (before anything is loaded), the sensors cannot be
// loaded or the pod cache does not sync. A
// connection that cannot be made, including a failed TLS handshake, is
// retried with backoff and logged at Warn, never returned.
func Run(ctx context.Context, cfg Config) error {
	if cfg.NucleusAddr == "" {
		return errors.New("nucleus address is empty")
	}
	var dialOpts []grpc.DialOption
	if cfg.TLSCSR != nil {
		if err := validateTransportMode(cfg); err != nil {
			return err
		}
	} else {
		var err error
		dialOpts, err = dialOptions(cfg)
		if err != nil {
			return err
		}
	}
	if cfg.DiagSocket != "" {
		if err := diag.ValidateSocketPath(cfg.DiagSocket); err != nil {
			return fmt.Errorf("diagnostic socket: %w", err)
		}
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	if cfg.Insecure {
		log.Warn("streaming to nucleusd in plaintext without authentication (--insecure)")
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}

	release, err := kernelRelease()
	if err != nil {
		return err
	}

	// The probe endpoints come up first: CSR bootstrap, the pod-cache sync
	// and the sensor load take a while, and the kubelet must see a live (if
	// not yet ready) process meanwhile. Once ctx ends /readyz is 503 at once;
	// the server itself closes last, when Run returns.
	probes := newProbeState(time.Now, startupGrace, ctx.Done())
	if cfg.HealthListen != "" {
		hs, err := serveHealth(cfg.HealthListen, probes, log)
		if err != nil {
			return err
		}
		defer hs.Close()
		log.Info("health endpoints listening", "addr", hs.Addr().String())
	}

	if cfg.TLSCSR != nil {
		clientCfg := *cfg.TLSCSR
		if clientCfg.NodeName == "" {
			clientCfg.NodeName = cfg.NodeName
		}
		if clientCfg.ServerName == "" {
			if cfg.ServerName != "" {
				clientCfg.ServerName = cfg.ServerName
			} else {
				clientCfg.ServerName = DefaultServerName
			}
		}
		if clientCfg.Logger == nil {
			clientCfg.Logger = log
		}
		if clientCfg.SignerName == "" {
			clientCfg.SignerName = certrot.DefaultSignerName
		}
		if clientCfg.Namespace == "" {
			clientCfg.Namespace = certrot.DefaultNamespace
		}
		if clientCfg.CASecretName == "" {
			clientCfg.CASecretName = certrot.DefaultCASecretName
		}
		if clientCfg.LeafTTL <= 0 {
			clientCfg.LeafTTL = certrot.DefaultLeafTTL
		}
		log.Info("bootstrapping client TLS certificate via CSR",
			"node", clientCfg.NodeName,
			"server_name", clientCfg.ServerName,
			"signer", clientCfg.SignerName,
			"ca_secret", clientCfg.Namespace+"/"+clientCfg.CASecretName,
			"ca_file", clientCfg.CAFile,
			"leaf_ttl", clientCfg.LeafTTL,
		)
		csrClient := certrot.NewCSRClient(cfg.Kube, clientCfg)
		probes.beginBootstrap()
		if err := csrClient.Bootstrap(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("bootstrap client TLS certificate: %w", err)
		}
		probes.endBootstrap()
		csrCtx, csrCancel := context.WithCancel(ctx)
		csrDone := make(chan struct{})
		go func() {
			defer close(csrDone)
			csrClient.Run(csrCtx)
		}()
		defer func() {
			csrCancel()
			<-csrDone
		}()
		dialOpts = grpcDialOptions(credentials.NewTLS(csrClient.TLSConfig()))
	}

	// The pod cache syncs before the sensors load, so the first window does
	// not span the wait.
	pods, stopPods, err := podLookup(ctx, cfg, log)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	defer stopPods()

	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("load kernel BTF: %w", err)
	}
	layout, err := kernlayout.Resolve(kspec)
	if err != nil {
		return fmt.Errorf("resolve kernel layout: %w", err)
	}
	dropReasons, dropSupported, err := kernlayout.ResolveDropReasons(kspec, nil)
	if err != nil {
		return fmt.Errorf("resolve skb drop reasons: %w", err)
	}
	var dropCodes []uint32
	if dropSupported {
		dropCodes = kernlayout.DropReasonCodes(dropReasons)
	}
	spec, err := bpfload.ParseSpec(bpfobj.Receptord())
	if err != nil {
		return err
	}
	// Per-CPU maps allocate a value for every possible CPU, not only the
	// online ones.
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("count possible CPUs: %w", err)
	}
	budget := cfg.FlowMapMemBudget
	if budget == 0 {
		budget = DefaultFlowMapMemBudget
	}
	flowSize, err := sizeFlowMaps(spec, budget, cpus)
	if err != nil {
		return err
	}
	if flowSize.Floored {
		log.Warn("flow map memory budget is below the minimum capacity: using the minimum, above the budget",
			"flow_map_mem_budget", budget, "possible_cpus", cpus, "flow_map_capacity", flowSize.Entries)
	}
	objs, err := instantiate(spec, abi.ReceptorConfig{
		Layout:              layout,
		RatelimitRatePerSec: cfg.RatelimitRatePerSec,
		RatelimitBurst:      cfg.RatelimitBurst,
	}, bpfload.Options{
		OptionalPrefixes: OptionalPrefixes,
		DropReasons:      dropCodes,
	})
	if err != nil {
		return fmt.Errorf("load sensors: %w", err)
	}
	probes.bpfLoaded()
	// Deferred calls run last-in first-out: the event reader closes before
	// the objects it reads from.
	defer func() {
		if err := objs.Close(); err != nil {
			log.Error("close sensors", "err", err)
		}
	}()
	for _, name := range objs.Skipped {
		log.Warn("optional sensor skipped: the kernel cannot attach it", "program", name)
	}

	var staticFeatures []autonomav1.Feature
	if objs.SkbDropReasonActive {
		staticFeatures = append(staticFeatures, autonomav1.Feature_FEATURE_SKB_DROP_REASON)
	}

	h, err := harvest.NewHarvester(objs.Collection)
	if err != nil {
		return err
	}
	events, err := harvest.NewEventReader(objs.Collection)
	if err != nil {
		return err
	}
	defer func() {
		if err := events.Close(); err != nil {
			log.Error("close event reader", "err", err)
		}
	}()

	res := cgroups.NewResolver(cfg.CgroupRoot, cgroups.WithLogger(log))
	if err := res.Start(ctx); err != nil {
		log.Warn("cgroup inotify watcher unavailable, falling back to rescan", "err", err)
	}
	defer func() {
		if err := res.Close(); err != nil {
			log.Error("close cgroup resolver", "err", err)
		}
	}()
	builder := batch.NewBuilder(batch.Meta{
		Version:       cfg.Version,
		NodeName:      cfg.NodeName,
		KernelRelease: release,
		BootTimeFn:    bootTimeNs,
	}, res, pods, cgroups.ReadSample)

	var diagState *diag.State
	if cfg.DiagSocket != "" {
		diagState = diag.NewState(diag.StaticInfo{
			Version:         cfg.Version,
			NodeName:        cfg.NodeName,
			KernelRelease:   release,
			FlowMapCapacity: objs.Collection.Maps["FLOW_STATS_0"].MaxEntries(),
			LoadedPrograms:  slices.Sorted(maps.Keys(objs.Collection.Programs)),
			SkippedPrograms: objs.Skipped,
			InitialFeatures: staticFeatures,
		})
		diagSrv, err := diag.ListenAndServe(cfg.DiagSocket, diagState, log)
		if err != nil {
			return fmt.Errorf("diagnostic socket: %w", err)
		}
		defer func() {
			if err := diagSrv.Close(); err != nil {
				log.Error("close diagnostic socket", "err", err)
			}
		}()
		log.Info("diagnostic socket listening", "path", diagSrv.SocketPath())
	}

	q := transport.NewQueue(queueCapacity)
	set := newSettings(clampInterval(cfg.FlushInterval), log)
	client := transport.NewClient(cfg.NucleusAddr, q, set.apply,
		transport.WithDialOptions(dialOpts...),
		transport.WithLogger(log))
	clientDone := make(chan error, 1)
	go func() { clientDone <- client.Run(ctx) }()

	l := &loop{
		log:            log,
		h:              h,
		events:         events,
		builder:        builder,
		q:              q,
		set:            set,
		probes:         probes,
		diag:           diagState,
		staticFeatures: staticFeatures,
		flowCap:        objs.Collection.Maps["FLOW_STATS_0"].MaxEntries(),
		summary: func(drain harvest.DrainPath, features []autonomav1.Feature) {
			log.Info("receptord started",
				"kernel", release,
				"node", cfg.NodeName,
				"nucleus", cfg.NucleusAddr,
				"transport", transportMode(cfg),
				"programs", slices.Sorted(maps.Keys(objs.Collection.Programs)),
				"skipped", objs.Skipped,
				"drain_path", drain,
				"features", features,
				"cgroup_root", res.Root(),
				"cgroup_watching", res.Watching(),
				"flush_interval", set.interval(),
				"flow_map_capacity", objs.Collection.Maps["FLOW_STATS_0"].MaxEntries(),
				"flow_map_mem_budget", budget,
				"possible_cpus", cpus)
		},
	}
	l.run(ctx)

	if err := <-clientDone; err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		log.Error("telemetry client", "err", err)
	}
	log.Info("receptord stopping")
	return nil
}

// dialOptions are the gRPC dial options for the stream to nucleusd: the
// transport credentials Config selects and the keepalive. Run uses it, and so
// do the tests, so what they check is what runs.
//
// It reads the TLS files, so unreadable ones fail here, at startup. The
// certificate is then re-read when the files change (tlsconf), and every
// handshake failure after this point is the transport client's to log and
// retry.
func dialOptions(cfg Config) ([]grpc.DialOption, error) {
	creds, err := transportCredentials(cfg)
	if err != nil {
		return nil, err
	}
	return grpcDialOptions(creds), nil
}

func grpcDialOptions(creds credentials.TransportCredentials) []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		// Ping an idle connection so a dead nucleusd is noticed, and so a
		// NAT or conntrack entry does not expire under a quiet stream.
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second,
			Timeout:             10 * time.Second,
			PermitWithoutStream: true,
		}),
	}
}

// transportMode names the validated mode of cfg for the startup log.
func transportMode(cfg Config) string {
	switch {
	case cfg.Insecure:
		return "insecure"
	case cfg.TLSCSR != nil:
		return "mtls-csr"
	default:
		return "mtls"
	}
}

// validateTransportMode verifies that cfg selects exactly one transport mode
// and satisfies its static prerequisites.
func validateTransportMode(cfg Config) error {
	switch {
	case cfg.Insecure && cfg.TLS != nil:
		return fmt.Errorf("%w: Insecure cannot be combined with TLS files", ErrTransportMode)
	case cfg.Insecure && cfg.TLSCSR != nil:
		return fmt.Errorf("%w: Insecure cannot be combined with TLSCSR", ErrTransportMode)
	case cfg.TLS != nil && cfg.TLSCSR != nil:
		return fmt.Errorf("%w: TLS files cannot be combined with TLSCSR", ErrTransportMode)
	case cfg.TLSCSR != nil:
		if cfg.Kube == nil {
			return fmt.Errorf("%w: TLSCSR requires a Kubernetes client", ErrTransportMode)
		}
		return nil
	case cfg.Insecure:
		return nil
	case cfg.TLS == nil:
		return fmt.Errorf("%w: set the TLS files (CA, Cert and Key), TLSCSR, or Insecure for plaintext gRPC", ErrTransportMode)
	}
	var missing []string
	for _, f := range []struct{ name, value string }{
		{"CA", cfg.TLS.CA},
		{"Cert", cfg.TLS.Cert},
		{"Key", cfg.TLS.Key},
	} {
		if f.value == "" {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: incomplete TLS files, missing %s", ErrTransportMode, strings.Join(missing, ", "))
	}
	return nil
}

// transportCredentials returns the credentials for the mode cfg selects, or
// an error wrapping ErrTransportMode when it does not select exactly one.
func transportCredentials(cfg Config) (credentials.TransportCredentials, error) {
	if err := validateTransportMode(cfg); err != nil {
		return nil, err
	}
	if cfg.Insecure {
		return insecure.NewCredentials(), nil
	}
	if cfg.TLSCSR != nil {
		return nil, fmt.Errorf("%w: TLSCSR credentials are bootstrapped by Run", ErrTransportMode)
	}
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = DefaultServerName
	}
	tc, err := tlsconf.ClientConfig(*cfg.TLS, serverName, tlsconf.WithLogger(cfg.Logger))
	if err != nil {
		return nil, fmt.Errorf("load TLS files: %w", err)
	}
	return credentials.NewTLS(tc), nil
}

// podLookup returns the pod metadata source and a func that stops it.
// Without a Kubernetes client it is an empty podmeta.Static. With one it is a
// node-scoped informer, and podLookup fails if its first list does not sync
// within podSyncTimeout.
func podLookup(ctx context.Context, cfg Config, log *slog.Logger) (podmeta.Lookup, func(), error) {
	if cfg.Kube == nil {
		log.Info("no Kubernetes client: running without pod metadata")
		return podmeta.Static{}, func() {}, nil
	}
	// The informer runs until its context ends, so the timeout cancels the
	// context only while the first sync is still pending.
	ictx, stop := context.WithCancel(ctx)
	timer := time.AfterFunc(podSyncTimeout, stop)
	inf, err := podmeta.NewInformer(ictx, cfg.Kube, cfg.NodeName)
	if !timer.Stop() && err == nil {
		err = errors.New("pod cache did not sync in time")
	}
	if err != nil {
		stop()
		return nil, nil, fmt.Errorf("watch pods (timeout %v): %w", podSyncTimeout, err)
	}
	return inf, stop, nil
}

// loop harvests once per flush interval and queues the window's batches.
type loop struct {
	log            *slog.Logger
	h              *harvest.Harvester
	events         *harvest.EventReader
	builder        *batch.Builder
	q              *transport.Queue
	set            *settings
	probes         *probeState
	diag           *diag.State
	staticFeatures []autonomav1.Feature
	flowCap        uint32
	// summary logs the startup line; it runs once, after the first window.
	summary func(harvest.DrainPath, []autonomav1.Feature)
	// tickFn is the work of one window; nil means l.tick. Tests replace it to
	// drive the loop, and stall it, without BPF.
	tickFn func() int

	windows      uint64
	readerFailed bool
}

// run ticks until ctx ends. The interval is re-read after every window, so a
// directive takes effect from the next one.
//
// Every completed tick is recorded for /healthz, whether or not it closed a
// window: a harvest that fails is logged and the loop is still alive. A tick
// that never returns is what the liveness window catches.
func (l *loop) run(ctx context.Context) {
	tick := l.tickFn
	if tick == nil {
		tick = l.tick
	}
	interval := l.set.interval()
	timer := time.NewTimer(interval)
	defer timer.Stop()
	l.probes.loopStarted(interval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		built := tick()
		if next := l.set.interval(); next != interval {
			l.log.Info("flush interval changed", "from", interval, "to", next)
			interval = next
		}
		if built > 0 {
			l.probes.batchBuilt()
		}
		l.probes.ticked(interval)
		timer.Reset(interval)
	}
}

// tick closes one window and queues its batches, returning how many it built.
// A batch goes out every window, even an empty one, so nucleusd sees the
// self-health.
func (l *loop) tick() int {
	win, flows, err := l.h.Harvest()
	if err != nil {
		// A partial drain still returns the flows it removed: ship them.
		l.log.Warn("harvest", "err", err, "flows", len(flows))
		if win == (harvest.Window{}) {
			return 0 // the epoch did not flip: no window was closed
		}
	}
	evs := l.events.Drain()
	if err := l.events.Err(); err != nil && !l.readerFailed {
		l.readerFailed = true
		l.log.Error("precursor event reader stopped", "err", err)
	}
	counters, err := l.h.Counters()
	if err != nil {
		l.log.Warn("read sensor counters", "err", err)
	}
	health := selfHealth(flows, evs, counters, healthSources{
		readerDropped: l.events.Dropped(),
		queueDropped:  l.q.Dropped(),
		flowCapacity:  l.flowCap,
		features:      mergeFeatures(l.staticFeatures, l.builder.Features()),
	})
	built := l.builder.BuildFiltered(batch.Input{Window: win, Flows: flows, Events: evs, Health: health}, l.set.filter())
	postFeatures := mergeFeatures(l.staticFeatures, l.builder.Features())
	if l.diag != nil {
		postHealth := proto.Clone(health).(*autonomav1.ReceptorSelfHealth)
		postHealth.ActiveFeatures = postFeatures
		l.diag.Update(diag.WindowUpdate{
			HarvestTime:     time.Now(),
			FlushInterval:   l.set.interval(),
			DrainPath:       string(l.h.DrainPath()),
			Batches:         built,
			WindowStartMono: win.StartMono,
			WindowEndMono:   win.EndMono,
			Health:          postHealth,
		})
	}
	for _, b := range built {
		l.q.Push(b)
	}
	l.windows++
	if l.windows == 1 {
		l.summary(l.h.DrainPath(), postFeatures)
	}
	return len(built)
}

// healthSources are the self-health inputs that do not come from the window.
type healthSources struct {
	// readerDropped counts events lost in userspace after the kernel
	// delivered them (EventReader.Dropped).
	readerDropped uint64
	// queueDropped counts batches the queue overwrote (Queue.Dropped).
	queueDropped uint64
	flowCapacity uint32
	// features lag one window: they are what the previous Build saw.
	features []autonomav1.Feature
}

// selfHealth assembles the self-health of one window. The counters are
// cumulative since the sensors loaded; the flow and cgroup counts are this
// window's.
func selfHealth(flows []harvest.Flow, events []abi.PrecursorEvent, c abi.ReceptorCounters, src healthSources) *autonomav1.ReceptorSelfHealth {
	cgs := make(map[uint64]struct{})
	for _, f := range flows {
		cgs[f.Key.CgroupID] = struct{}{}
	}
	for _, ev := range events {
		cgs[ev.CgroupID] = struct{}{}
	}
	return &autonomav1.ReceptorSelfHealth{
		// Events the kernel could not reserve in the ring plus events lost
		// on the way out of it.
		RingbufEventsDropped: c.RingbufDropped + src.readerDropped,
		// Only batches the queue overwrote. Batches already handed to gRPC
		// when a stream fails are lost without being counted: a known MVP
		// limit.
		GrpcBatchesDropped:         src.queueDropped,
		ActiveFlowEntries:          uint32(len(flows)),
		TrackedCgroups:             uint32(len(cgs)),
		SkbEventsFiltered:          c.SkbEventsFiltered,
		SockCtxMisses:              c.SockCtxMisses,
		PrecursorEventsRatelimited: c.PrecursorRatelimited,
		FlowMapCapacity:            src.flowCapacity,
		ActiveFeatures:             src.features,
	}
}

// mergeFeatures returns the deduplicated, sorted union of a and b.
func mergeFeatures(a, b []autonomav1.Feature) []autonomav1.Feature {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make([]autonomav1.Feature, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	slices.Sort(out)
	return slices.Compact(out)
}

// settings is the part of the configuration nucleusd may change. The
// directive callback writes it and the harvest loop reads it.
type settings struct {
	log   *slog.Logger
	mu    sync.Mutex
	flush time.Duration
	flt   batch.Filter
}

func newSettings(flush time.Duration, log *slog.Logger) *settings {
	return &settings{flush: flush, log: log}
}

// apply stores a directive. It runs on the stream's receive goroutine and
// never blocks beyond the mutex.
//
// A directive is a settings directive iff flush_interval_ms != 0: it sets the
// interval and replaces the namespace and cgroup-prefix filter lists (empty
// lists clear them). Any other directive only acknowledges batches and changes
// nothing, so the per-batch acks of nucleusd cannot clear active filters.
func (s *settings) apply(d *autonomav1.NucleusDirective) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ms := d.GetFlushIntervalMs()
	if ms == 0 {
		hasFilters := len(d.GetIncludeNamespaces()) > 0 ||
			len(d.GetExcludeNamespaces()) > 0 ||
			len(d.GetIncludeCgroupPrefixes()) > 0 ||
			len(d.GetExcludeCgroupPrefixes()) > 0
		if hasFilters && s.log != nil {
			s.log.Warn("ignoring filter lists on directive with flush_interval_ms=0; filter updates require flush_interval_ms != 0",
				"ack_sequence_no", d.GetAckSequenceNo())
		}
		return
	}
	s.flush = clampInterval(time.Duration(ms) * time.Millisecond)
	s.flt = batch.Filter{
		IncludeNamespaces:     slices.Clone(d.GetIncludeNamespaces()),
		ExcludeNamespaces:     slices.Clone(d.GetExcludeNamespaces()),
		IncludeCgroupPrefixes: slices.Clone(d.GetIncludeCgroupPrefixes()),
		ExcludeCgroupPrefixes: slices.Clone(d.GetExcludeCgroupPrefixes()),
	}
}

func (s *settings) interval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flush
}

// filter returns a copy of the active FR-4.2 workload filter.
func (s *settings) filter() batch.Filter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flt.Clone()
}

// excluded returns a copy of the namespaces to drop.
func (s *settings) excluded() []string {
	return s.filter().ExcludeNamespaces
}

// clampInterval maps 0 to DefaultFlushInterval and clamps anything else to
// MinFlushInterval..MaxFlushInterval.
func clampInterval(d time.Duration) time.Duration {
	if d == 0 {
		return DefaultFlushInterval
	}
	return min(max(d, MinFlushInterval), MaxFlushInterval)
}

// kernelRelease is uname -r.
func kernelRelease() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", fmt.Errorf("uname: %w", err)
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

// bootTimeNs is CLOCK_REALTIME - CLOCK_MONOTONIC in nanoseconds: the wall
// time at which the monotonic clock of the window bounds was zero. It is read
// per batch so an NTP step shows in the next batch (FR-3.3); 0 if a clock
// cannot be read.
func bootTimeNs() uint64 {
	var real, mono unix.Timespec
	if unix.ClockGettime(unix.CLOCK_REALTIME, &real) != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono) != nil {
		return 0
	}
	r, m := real.Nano(), mono.Nano()
	if r <= m {
		return 0
	}
	return uint64(r - m)
}
