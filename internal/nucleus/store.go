// Package nucleus is the minimal nucleusd: it ingests the telemetry batches
// every receptord streams, aggregates them in memory, and serves them as JSON
// and Prometheus metrics.
package nucleus

import (
	"cmp"
	"slices"
	"sync"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

const (
	// workloadTTL is how long a workload may go unseen before a read, or the
	// throttled sweep in Ingest, drops it.
	workloadTTL = 10 * time.Minute
	// maxSignals is the size of a workload's signal ring.
	maxSignals = 32
	// maxEndpoints is the most endpoints one workload keeps.
	maxEndpoints = 4096
	// maxWorkloads is the most workloads the store keeps, over all nodes.
	maxWorkloads = 10000
	// sweepInterval is the least time between two stale sweeps on Ingest.
	sweepInterval = time.Minute
)

// WorkloadFilter narrows Workloads. An empty field matches everything.
type WorkloadFilter struct {
	Namespace string
	Pod       string
}

// workloadKey identifies a cgroup. cgroup ids are only unique per node.
type workloadKey struct {
	node     string
	cgroupID uint64
}

// endpointKey identifies a remote endpoint of one workload. The IP is its
// text form, so an IPv4 address matches whether it arrives as 4 bytes or as
// an IPv4-mapped IPv6 address.
type endpointKey struct {
	direction  autonomav1.Direction
	protocol   autonomav1.Protocol
	remoteIP   string
	remotePort uint32
	localPort  uint32
}

// StoreOption configures a Store at construction time.
type StoreOption func(*Store)

// WithWorkloadTTL overrides how long a workload may go unseen before reads,
// sweeps, or persistence hydration drop it. Non-positive values are ignored.
func WithWorkloadTTL(ttl time.Duration) StoreOption {
	return func(s *Store) {
		if ttl > 0 {
			s.workloadTTL = ttl
		}
	}
}

// endpoint holds the cumulative totals of one endpointKey.
type endpoint struct {
	txBytes, rxBytes, txPackets, rxPackets uint64
	attempts, successes, failures          uint64
	activeCloses, retransmits              uint64
	srttSumUs, srttSamples                 uint64
	firstSeen, lastSeen                    time.Time
	touched                                uint64 // Store.clock stamp of the latest window; the lowest is evicted first
	dirtyGen                               uint64 // Store.dirtyGen of the latest update
}

type workload struct {
	node                                string
	cgroupID                            uint64
	cgroupPath, namespace, podUID, pod  string
	container, containerID, systemdUnit string
	lastSeen                            time.Time
	touched                             uint64 // Store.clock stamp of the latest batch; the lowest is evicted first at the cap
	dirtyGen                            uint64 // Store.dirtyGen of the latest update
	signalsDirtyGen                     uint64 // Store.dirtyGen of the latest signal append
	resources                           *ResourcesView
	endpoints                           map[endpointKey]*endpoint
	signals                             []SignalView // oldest first, at most maxSignals
}

type node struct {
	version, kernel string
	lastSeen        time.Time
	batches         uint64
	health          *SelfHealthView
	dirtyGen        uint64 // Store.dirtyGen of the latest update
}

// Store is the in-memory aggregate of everything the receptords sent. It is
// safe for concurrent use.
type Store struct {
	now func() time.Time

	// maxEndpoints, maxWorkloads and workloadTTL are fields so tests and options can adjust them.
	maxEndpoints int
	maxWorkloads int
	workloadTTL  time.Duration

	mu               sync.RWMutex
	workloads        map[workloadKey]*workload
	nodes            map[string]*node
	clock            uint64 // counts workload and endpoint touches, for exact least-recently-seen order
	dirtyGen         uint64 // monotonic counter bumped on every mutation (for persistence)
	evictGen         uint64 // monotonic counter bumped on workload/endpoint eviction or cgroup reuse
	endpointsEvicted uint64
	workloadsEvicted uint64
	lastSweep        time.Time // when Ingest last dropped stale workloads
}

// NewStore returns an empty Store. now supplies the wall time stamped on
// everything ingested and judges workload staleness on reads.
func NewStore(now func() time.Time, opts ...StoreOption) *Store {
	s := &Store{
		now:          now,
		maxEndpoints: maxEndpoints,
		maxWorkloads: maxWorkloads,
		workloadTTL:  workloadTTL,
		workloads:    map[workloadKey]*workload{},
		nodes:        map[string]*node{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Ingest folds one batch into the store. A window split over several batches
// is just several calls: flow counters are deltas, so parts add up, and
// metadata and resources are only replaced by what a part actually carries.
//
// At most once per sweepInterval it first drops the stale workloads, so the
// store stays bounded when nobody reads it; maxWorkloads bounds it between
// sweeps.
func (s *Store) Ingest(b *autonomav1.ReceptorTelemetryBatch) {
	if b == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Sub(s.lastSweep) >= sweepInterval {
		s.evictStaleLocked()
		s.lastSweep = now
	}
	s.dirtyGen++

	n := s.nodes[b.GetNodeName()]
	if n == nil {
		n = &node{}
		s.nodes[b.GetNodeName()] = n
	}
	setIfNotEmpty(&n.version, b.GetReceptordVersion())
	setIfNotEmpty(&n.kernel, b.GetKernelRelease())
	n.lastSeen = now
	n.batches++
	n.dirtyGen = s.dirtyGen
	if h := b.GetSelfHealth(); h != nil {
		n.health = newSelfHealthView(h)
	}

	for _, ws := range b.GetWorkloads() {
		if ws == nil {
			continue
		}
		s.ingestWorkload(b, ws, now)
	}
}

func (s *Store) ingestWorkload(b *autonomav1.ReceptorTelemetryBatch, ws *autonomav1.WorkloadSnapshot, now time.Time) {
	key := workloadKey{node: b.GetNodeName(), cgroupID: ws.GetCgroupId()}
	w := s.workloads[key]
	if w == nil {
		if len(s.workloads) >= s.maxWorkloads {
			s.evictWorkload()
		}
		w = &workload{node: key.node, cgroupID: key.cgroupID, endpoints: map[endpointKey]*endpoint{}}
		s.workloads[key] = w
	} else if w.cgroupPath != "" && ws.GetCgroupPath() != "" && w.cgroupPath != ws.GetCgroupPath() {
		// Linux kernfs can reuse a cgroup_id for a newly created cgroup at a
		// different path; discard stale metadata, resources, endpoints, and signals.
		w = &workload{node: key.node, cgroupID: key.cgroupID, endpoints: map[endpointKey]*endpoint{}}
		s.workloads[key] = w
		s.evictGen++
	}
	s.clock++
	w.touched = s.clock
	w.lastSeen = now
	w.dirtyGen = s.dirtyGen

	// A cgroup's metadata does not go away, so a window that lacks it (an
	// unresolved pod, or a later part of a split) keeps what was known.
	setIfNotEmpty(&w.cgroupPath, ws.GetCgroupPath())
	setIfNotEmpty(&w.namespace, ws.GetNamespace())
	setIfNotEmpty(&w.podUID, ws.GetPodUid())
	setIfNotEmpty(&w.pod, ws.GetPodName())
	setIfNotEmpty(&w.container, ws.GetContainerName())
	setIfNotEmpty(&w.containerID, ws.GetContainerId())
	setIfNotEmpty(&w.systemdUnit, ws.GetSystemdUnit())

	if r := ws.GetResources(); r != nil {
		w.resources = newResourcesView(r)
	}
	for _, f := range ws.GetFlows() {
		s.addFlow(w, f, now)
	}
	if sigs := ws.GetSignals(); len(sigs) > 0 {
		for _, p := range sigs {
			if len(w.signals) == maxSignals {
				w.signals = slices.Delete(w.signals, 0, 1)
			}
			w.signals = append(w.signals, newSignalView(p, b.GetBootTimeUnixNs()))
		}
		w.signalsDirtyGen = s.dirtyGen
	}
}

func setIfNotEmpty(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

// addFlow adds one window's counters to the endpoint, creating it (and
// evicting the least recently seen one at the cap) when it is new.
func (s *Store) addFlow(w *workload, f *autonomav1.FlowWindowRecord, now time.Time) {
	key := endpointKey{
		direction:  f.GetDirection(),
		protocol:   f.GetProtocol(),
		remoteIP:   ipString(f.GetRemoteIp()),
		remotePort: f.GetRemotePort(),
		localPort:  f.GetLocalPort(),
	}
	e := w.endpoints[key]
	if e == nil {
		if len(w.endpoints) >= s.maxEndpoints {
			s.evictEndpoint(w)
		}
		e = &endpoint{firstSeen: now}
		w.endpoints[key] = e
	}
	s.clock++
	e.touched = s.clock
	e.lastSeen = now
	e.dirtyGen = s.dirtyGen

	e.txBytes += f.GetTxBytes()
	e.rxBytes += f.GetRxBytes()
	e.txPackets += f.GetTxPackets()
	e.rxPackets += f.GetRxPackets()
	e.attempts += uint64(f.GetConnectAttempts())
	e.successes += uint64(f.GetConnectSuccesses())
	e.failures += uint64(f.GetConnectFailures())
	e.activeCloses += uint64(f.GetActiveCloses())
	e.retransmits += uint64(f.GetRetransmits())
	e.srttSumUs += f.GetSrttSumUs()
	e.srttSamples += uint64(f.GetSrttSamples())
}

// evictEndpoint drops the workload's least recently seen endpoint.
func (s *Store) evictEndpoint(w *workload) {
	var oldest endpointKey
	var oldestTouched uint64
	first := true
	for k, e := range w.endpoints {
		if first || e.touched < oldestTouched {
			oldest, oldestTouched, first = k, e.touched, false
		}
	}
	delete(w.endpoints, oldest)
	s.endpointsEvicted++
	s.evictGen++
}

// evictWorkload drops the least recently seen workload. It scans every
// workload, which only happens for a new workload at the cap.
func (s *Store) evictWorkload() {
	var oldest workloadKey
	var oldestTouched uint64
	first := true
	for k, w := range s.workloads {
		if first || w.touched < oldestTouched {
			oldest, oldestTouched, first = k, w.touched, false
		}
	}
	delete(s.workloads, oldest)
	s.workloadsEvicted++
	s.evictGen++
}

// evictStaleLocked drops workloads not seen for longer than s.workloadTTL.
func (s *Store) evictStaleLocked() {
	now := s.now()
	evicted := false
	for k, w := range s.workloads {
		if now.Sub(w.lastSeen) > s.workloadTTL {
			delete(s.workloads, k)
			evicted = true
		}
	}
	if evicted {
		s.dirtyGen++
		s.evictGen++
	}
}

// Workloads returns the workloads matching filter, sorted by namespace, pod,
// container, cgroup id and node. It first drops workloads unseen for 10
// minutes.
func (s *Store) Workloads(filter WorkloadFilter) []WorkloadView {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictStaleLocked()

	views := make([]WorkloadView, 0, len(s.workloads))
	for _, w := range s.workloads {
		if filter.Namespace != "" && w.namespace != filter.Namespace {
			continue
		}
		if filter.Pod != "" && w.pod != filter.Pod {
			continue
		}
		views = append(views, w.view())
	}
	slices.SortFunc(views, func(a, b WorkloadView) int {
		return cmp.Or(
			cmp.Compare(a.Namespace, b.Namespace),
			cmp.Compare(a.Pod, b.Pod),
			cmp.Compare(a.Container, b.Container),
			cmp.Compare(a.CgroupID, b.CgroupID),
			cmp.Compare(a.Node, b.Node),
		)
	})
	return views
}

// WorkloadCount is the number of workloads held, after dropping stale ones.
func (s *Store) WorkloadCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictStaleLocked()
	return len(s.workloads)
}

// EndpointsEvicted is how many endpoints the per-workload cap has evicted.
func (s *Store) EndpointsEvicted() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.endpointsEvicted
}

// WorkloadsEvicted is how many workloads the workload cap has evicted.
func (s *Store) WorkloadsEvicted() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.workloadsEvicted
}

// Nodes returns every node that has sent a batch, sorted by name.
func (s *Store) Nodes() []NodeView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	views := make([]NodeView, 0, len(s.nodes))
	for name, n := range s.nodes {
		views = append(views, NodeView{
			Node:          name,
			ReceptordVer:  n.version,
			KernelRelease: n.kernel,
			LastSeen:      n.lastSeen.UTC(),
			Batches:       n.batches,
			SelfHealth:    n.health, // replaced, never modified
		})
	}
	slices.SortFunc(views, func(a, b NodeView) int { return cmp.Compare(a.Node, b.Node) })
	return views
}

func (w *workload) view() WorkloadView {
	eps := make([]EndpointView, 0, len(w.endpoints))
	for k, e := range w.endpoints {
		var avg uint64
		if e.srttSamples > 0 {
			avg = e.srttSumUs / e.srttSamples
		}
		eps = append(eps, EndpointView{
			Direction:       directionName(k.direction),
			Protocol:        protocolName(k.protocol),
			RemoteIP:        k.remoteIP,
			RemotePort:      k.remotePort,
			LocalPort:       k.localPort,
			TxBytes:         e.txBytes,
			RxBytes:         e.rxBytes,
			TxPackets:       e.txPackets,
			RxPackets:       e.rxPackets,
			ConnectAttempts: e.attempts,
			ConnectSuccess:  e.successes,
			ConnectFailures: e.failures,
			ActiveCloses:    e.activeCloses,
			Retransmits:     e.retransmits,
			SRTTAvgUs:       avg,
			FirstSeen:       e.firstSeen.UTC(),
			LastSeen:        e.lastSeen.UTC(),
		})
	}
	slices.SortFunc(eps, func(a, b EndpointView) int {
		return cmp.Or(
			cmp.Compare(a.Direction, b.Direction),
			cmp.Compare(a.Protocol, b.Protocol),
			cmp.Compare(a.RemoteIP, b.RemoteIP),
			cmp.Compare(a.RemotePort, b.RemotePort),
			cmp.Compare(a.LocalPort, b.LocalPort),
		)
	})
	return WorkloadView{
		Node:        w.node,
		CgroupID:    w.cgroupID,
		CgroupPath:  w.cgroupPath,
		Namespace:   w.namespace,
		PodUID:      w.podUID,
		Pod:         w.pod,
		Container:   w.container,
		ContainerID: w.containerID,
		SystemdUnit: w.systemdUnit,
		LastSeen:    w.lastSeen.UTC(),
		Resources:   w.resources, // replaced, never modified
		Endpoints:   eps,
		Signals:     append(make([]SignalView, 0, len(w.signals)), w.signals...),
	}
}
