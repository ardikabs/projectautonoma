// Package batch turns one harvest window into the ReceptorTelemetryBatch
// messages that go to nucleusd: it groups flows and precursor events by owning
// cgroup, attaches workload metadata and resource deltas, and splits a window
// that would exceed the batch size cap into parts (SRS FR-3.3, FR-4.1, FR-4.2).
package batch

import (
	"math"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/cgroups"
	"github.com/ardikabs/projectautonoma/internal/harvest"
	"github.com/ardikabs/projectautonoma/internal/podmeta"
)

// DefaultMaxBytes is the batch size cap used when Meta.MaxBytes is not
// positive (SRS FR-4.1).
const DefaultMaxBytes = 256 << 10

// forgetAfter is the number of consecutive windows a cgroup may be absent
// before its resource baseline is dropped. Until then an absent cgroup is
// still sampled every window (see Build), so this bounds both the builder's
// memory and the per-window sampling to the cgroups seen in the last
// forgetAfter windows (one minute at the default 500 ms interval).
const forgetAfter = 120

// Wire field numbers the size arithmetic depends on, read from the generated
// descriptors so a proto renumbering cannot silently skew the batch size.
var (
	fieldBatchWorkloads  = fieldNumber(&autonomav1.ReceptorTelemetryBatch{}, "workloads")
	fieldSnapshotFlows   = fieldNumber(&autonomav1.WorkloadSnapshot{}, "flows")
	fieldSnapshotSignals = fieldNumber(&autonomav1.WorkloadSnapshot{}, "signals")
)

func fieldNumber(m proto.Message, name protoreflect.Name) protowire.Number {
	fd := m.ProtoReflect().Descriptor().Fields().ByName(name)
	if fd == nil {
		panic("batch: no field " + string(name))
	}
	return protowire.Number(fd.Number())
}

// Meta is the identity and limits stamped on every batch.
type Meta struct {
	Version, NodeName, KernelRelease string
	// BootTimeFn returns CLOCK_REALTIME - CLOCK_MONOTONIC in nanoseconds. It
	// is called once per batch so an NTP step shows up in the next batch
	// (FR-3.3). A nil BootTimeFn stamps 0.
	BootTimeFn func() uint64
	// MaxBytes caps the serialized size of one batch. Zero or negative means
	// DefaultMaxBytes.
	MaxBytes int
}

// Input is one harvest window.
type Input struct {
	Window harvest.Window
	Flows  []harvest.Flow
	Events []abi.PrecursorEvent
	// Health is copied into every batch of the window. The caller owns it.
	Health *autonomav1.ReceptorSelfHealth
}

// Builder assembles batches. Build keeps per-cgroup state between windows, so
// the windows of one Builder must be built in order. It is safe for
// concurrent use.
type Builder struct {
	meta Meta
	res  *cgroups.Resolver
	pods podmeta.Lookup
	read func(dir string, monoNow uint64) (cgroups.Sample, error)

	mu     sync.Mutex
	seq    uint64
	window uint64 // windows built so far
	state  map[uint64]*cgroupState
	feats  featureSet
}

// cgroupState is the resource baseline of one cgroup.
type cgroupState struct {
	dir      string         // the cgroup directory, to sample it in windows it is absent from
	prev     cgroups.Sample // taken at the end of the previous window
	lastSeen uint64         // Builder.window of the last window that included the cgroup
	sampled  uint64         // Builder.window prev was taken in
}

// NewBuilder returns a Builder. res locates a cgroup's directory, pods may be
// nil (bare-metal hosts have no pod metadata), and readSample reads one
// cgroup directory stamped with the given monotonic time; production passes
// cgroups.ReadSample.
func NewBuilder(meta Meta, res *cgroups.Resolver, pods podmeta.Lookup, readSample func(dir string, monoNow uint64) (cgroups.Sample, error)) *Builder {
	if meta.MaxBytes <= 0 {
		meta.MaxBytes = DefaultMaxBytes
	}
	return &Builder{
		meta:  meta,
		res:   res,
		pods:  pods,
		read:  readSample,
		state: make(map[uint64]*cgroupState),
	}
}

// Features returns the optional kernel cgroup capabilities observed across
// samples read so far: memory.peak, PSI and the cpu.pressure full line.
// Capabilities are monotonically latched so quiet or filtered-out windows do
// not clear them.
func (b *Builder) Features() []autonomav1.Feature {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.feats.list()
}

// group is the data of one cgroup within a window.
type group struct {
	flows  []harvest.Flow
	events []abi.PrecursorEvent
}

// Filter selects which workloads BuildFiltered emits (SRS FR-4.2).
//
// An empty include list means "include all". Exclusion always wins over
// inclusion across both namespace and cgroup path prefix dimensions:
//
//   - A workload is dropped if its resolved namespace is in ExcludeNamespaces,
//     or if its cgroup path starts with any prefix in ExcludeCgroupPrefixes.
//   - If IncludeNamespaces is non-empty, only workloads with a resolved
//     namespace in IncludeNamespaces are kept. Workloads without a resolved
//     namespace (bare-metal systemd units, unresolved pods, and node-scope
//     cgroup_id == 0) have an empty namespace and are dropped.
//   - If IncludeCgroupPrefixes is non-empty, only workloads whose cgroup path
//     starts with at least one prefix in IncludeCgroupPrefixes are kept.
//     Workloads without a resolved cgroup path (unresolved cgroups and
//     node-scope cgroup_id == 0) have an empty path and are dropped.
//
// Empty strings in any slice are ignored.
type Filter struct {
	IncludeNamespaces     []string
	ExcludeNamespaces     []string
	IncludeCgroupPrefixes []string
	ExcludeCgroupPrefixes []string
}

// Clone returns a copy of f whose slices do not alias f's.
func (f Filter) Clone() Filter {
	return Filter{
		IncludeNamespaces:     slices.Clone(f.IncludeNamespaces),
		ExcludeNamespaces:     slices.Clone(f.ExcludeNamespaces),
		IncludeCgroupPrefixes: slices.Clone(f.IncludeCgroupPrefixes),
		ExcludeCgroupPrefixes: slices.Clone(f.ExcludeCgroupPrefixes),
	}
}

// IsEmpty reports whether f specifies no non-blank inclusion or exclusion rules.
func (f Filter) IsEmpty() bool {
	hasNonBlank := func(ss []string) bool {
		for _, s := range ss {
			if strings.TrimSpace(s) != "" {
				return true
			}
		}
		return false
	}
	return !hasNonBlank(f.IncludeNamespaces) &&
		!hasNonBlank(f.ExcludeNamespaces) &&
		!hasNonBlank(f.IncludeCgroupPrefixes) &&
		!hasNonBlank(f.ExcludeCgroupPrefixes)
}

// Allow reports whether a workload with the given resolved namespace and
// cgroup path passes f.
func (f Filter) Allow(namespace, cgroupPath string) bool {
	return compileFilter(f).allow(namespace, cgroupPath)
}

type compiledFilter struct {
	incNS   map[string]struct{}
	excNS   map[string]struct{}
	incPath []string
	excPath []string
}

func normalizeCgroupPrefix(raw string) (string, bool) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", false
	}
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return "/", true
	}
	return "/" + trimmed, true
}

func matchCgroupPrefix(path, pre string) bool {
	return pre == "/" || path == pre || strings.HasPrefix(path, pre+"/")
}

func compileFilter(f Filter) compiledFilter {
	var cf compiledFilter
	for _, ns := range f.IncludeNamespaces {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		if cf.incNS == nil {
			cf.incNS = make(map[string]struct{}, len(f.IncludeNamespaces))
		}
		cf.incNS[ns] = struct{}{}
	}
	for _, ns := range f.ExcludeNamespaces {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		if cf.excNS == nil {
			cf.excNS = make(map[string]struct{}, len(f.ExcludeNamespaces))
		}
		cf.excNS[ns] = struct{}{}
	}
	for _, raw := range f.IncludeCgroupPrefixes {
		if p, ok := normalizeCgroupPrefix(raw); ok {
			cf.incPath = append(cf.incPath, p)
		}
	}
	for _, raw := range f.ExcludeCgroupPrefixes {
		if p, ok := normalizeCgroupPrefix(raw); ok {
			cf.excPath = append(cf.excPath, p)
		}
	}
	return cf
}

func (cf compiledFilter) allow(namespace, cgroupPath string) bool {
	if namespace != "" {
		if _, drop := cf.excNS[namespace]; drop {
			return false
		}
	}
	if cgroupPath != "" {
		for _, pre := range cf.excPath {
			if matchCgroupPrefix(cgroupPath, pre) {
				return false
			}
		}
	}
	if len(cf.incNS) > 0 {
		if namespace == "" {
			return false
		}
		if _, ok := cf.incNS[namespace]; !ok {
			return false
		}
	}
	if len(cf.incPath) > 0 {
		if cgroupPath == "" {
			return false
		}
		matched := false
		for _, pre := range cf.incPath {
			if matchCgroupPrefix(cgroupPath, pre) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// Build is a shorthand for BuildFiltered(in, Filter{ExcludeNamespaces: exclude}).
func (b *Builder) Build(in Input, exclude []string) []*autonomav1.ReceptorTelemetryBatch {
	return b.BuildFiltered(in, Filter{ExcludeNamespaces: exclude})
}

// BuildFiltered returns the batches for one window, always at least one so
// that the self-health reaches nucleusd in a quiet window. When the serialized
// window would exceed MaxBytes it is split along WorkloadSnapshot boundaries
// into parts that share the window bounds; a single WorkloadSnapshot that is
// itself too large is split by its records, and each of its parts repeats the
// workload metadata while only the first carries the resources.
//
// filter selects which workloads are included before resource sampling and
// serialization (SRS FR-4.2). A cgroup whose directory cannot be found still
// gets a snapshot with only its id (unless filtered out), and cgroup id 0 is
// the node scope.
//
// Resources are a delta over the last window only: every tracked cgroup is
// sampled every window, also in windows it is absent from (which emit nothing
// for it), so its baseline is always one window old. A cgroup's first window
// carries no resources.
//
// A batch's SequenceNo is unique and increases by one per batch. MaxBytes
// smaller than the fixed batch overhead plus one record cannot be honored;
// BuildFiltered then emits one record per part.
func (b *Builder) BuildFiltered(in Input, filter Filter) []*autonomav1.ReceptorTelemetryBatch {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.window++

	cf := compileFilter(filter)

	groups := make(map[uint64]*group)
	at := func(id uint64) *group {
		g := groups[id]
		if g == nil {
			g = &group{}
			groups[id] = g
		}
		return g
	}
	for _, f := range in.Flows {
		g := at(f.Key.CgroupID)
		g.flows = append(g.flows, f)
	}
	for _, ev := range in.Events {
		g := at(ev.CgroupID)
		g.events = append(g.events, ev)
	}
	ids := make([]uint64, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	snaps := make([]*snapshot, 0, len(ids))
	for _, id := range ids {
		ident, w, found := b.identify(id)
		if !cf.allow(ident.namespace, ident.path) {
			delete(b.state, id)
			continue
		}
		s := &snapshot{ident: ident}
		if found {
			s.res = b.resources(id, w, in.Window.EndMono)
		}
		g := groups[id]
		s.addFlows(g.flows)
		s.addSignals(g.events)
		snaps = append(snaps, s)
	}
	b.forget()
	b.refresh(in.Window.EndMono)

	return b.assemble(in, snaps)
}

// identify resolves a cgroup id to its snapshot identity. found reports
// whether the resolver knew the directory.
func (b *Builder) identify(id uint64) (ident identity, w cgroups.Workload, found bool) {
	ident.cgroupID = id
	if id == 0 {
		return ident, w, false
	}
	w, found = b.res.Lookup(id)
	if !found {
		return ident, w, false
	}
	ident.path = w.Path
	ident.podUID = w.PodUID
	ident.containerID = w.ContainerID
	ident.systemdUnit = w.SystemdUnit
	if w.PodUID != "" && b.pods != nil {
		if pod, ok := b.pods.ByUID(w.PodUID); ok {
			ident.namespace = pod.Namespace
			ident.podName = pod.Name
			ident.containerName = pod.ContainerNames[w.ContainerID]
		}
	}
	return ident, w, true
}

// resources reads the cgroup and returns its delta against the baseline taken
// at the end of the previous window. The first sight of a cgroup only records
// the baseline. A failed read returns nil and drops the baseline, so the next
// window re-baselines instead of emitting a delta over two windows.
func (b *Builder) resources(id uint64, w cgroups.Workload, mono uint64) *autonomav1.CgroupResourceDelta {
	dir := filepath.Join(b.res.Root(), w.Path)
	cur, err := b.read(dir, mono)
	if err != nil {
		delete(b.state, id)
		return nil
	}
	b.feats.observe(cur)
	st := b.state[id]
	if st == nil {
		b.state[id] = &cgroupState{dir: dir, prev: cur, lastSeen: b.window, sampled: b.window}
		return nil
	}
	prev, fresh := st.prev, st.sampled == b.window-1
	st.dir, st.prev, st.lastSeen, st.sampled = dir, cur, b.window, b.window
	if !fresh {
		return nil
	}
	return cgroups.Delta(prev, cur)
}

// forget drops the baseline of every cgroup absent for forgetAfter windows.
func (b *Builder) forget() {
	for id, st := range b.state {
		if b.window-st.lastSeen >= forgetAfter {
			delete(b.state, id)
		}
	}
}

// refresh samples every tracked cgroup this window did not include, so its
// baseline stays one window old. It emits nothing, and a failed read drops
// the baseline (the cgroup is most likely gone). The cost per window is one
// sample per cgroup seen in the last forgetAfter windows.
func (b *Builder) refresh(mono uint64) {
	for id, st := range b.state {
		if st.sampled == b.window {
			continue
		}
		cur, err := b.read(st.dir, mono)
		if err != nil {
			delete(b.state, id)
			continue
		}
		b.feats.observe(cur)
		st.prev = cur
		st.sampled = b.window
	}
}

// featureSet collects which optional capabilities a window's samples showed.
type featureSet struct{ peak, psi, psiCPUFull bool }

func (f *featureSet) observe(s cgroups.Sample) {
	f.peak = f.peak || s.HasPeak
	f.psi = f.psi || s.HasPSI
	f.psiCPUFull = f.psiCPUFull || s.HasPSICPUFull
}

func (f *featureSet) list() []autonomav1.Feature {
	var out []autonomav1.Feature
	if f.peak {
		out = append(out, autonomav1.Feature_FEATURE_MEMORY_PEAK)
	}
	if f.psi {
		out = append(out, autonomav1.Feature_FEATURE_PSI)
	}
	if f.psiCPUFull {
		out = append(out, autonomav1.Feature_FEATURE_PSI_CPU_FULL)
	}
	return out
}

// assemble packs snaps into parts and stamps the batch header on each.
func (b *Builder) assemble(in Input, snaps []*snapshot) []*autonomav1.ReceptorTelemetryBatch {
	header := func() *autonomav1.ReceptorTelemetryBatch {
		h := &autonomav1.ReceptorTelemetryBatch{
			ReceptordVersion:  b.meta.Version,
			NodeName:          b.meta.NodeName,
			KernelRelease:     b.meta.KernelRelease,
			WindowStartMonoNs: in.Window.StartMono,
			WindowEndMonoNs:   in.Window.EndMono,
		}
		if in.Health != nil {
			h.SelfHealth = proto.Clone(in.Health).(*autonomav1.ReceptorSelfHealth)
		}
		return h
	}

	// The varying header fields are measured at their widest so the size of
	// a part never exceeds the budget whatever sequence number and boot time
	// it ends up with.
	widest := header()
	widest.SequenceNo = math.MaxUint64
	widest.BootTimeUnixNs = math.MaxUint64
	widest.WindowPart = math.MaxUint32
	widest.WindowPartCount = math.MaxUint32
	parts := pack(snaps, b.meta.MaxBytes-proto.Size(widest))

	out := make([]*autonomav1.ReceptorTelemetryBatch, len(parts))
	for i, workloads := range parts {
		b.seq++
		batch := header()
		batch.SequenceNo = b.seq
		if b.meta.BootTimeFn != nil {
			batch.BootTimeUnixNs = b.meta.BootTimeFn()
		}
		batch.Workloads = workloads
		batch.WindowPart = uint32(i)
		batch.WindowPartCount = uint32(len(parts))
		out[i] = batch
	}
	return out
}

// identity is the metadata of a WorkloadSnapshot.
type identity struct {
	cgroupID                                uint64
	path, namespace, podUID, podName        string
	containerName, systemdUnit, containerID string
}

func (id identity) snapshot(res *autonomav1.CgroupResourceDelta, flows []*autonomav1.FlowWindowRecord, signals []*autonomav1.PrecursorRecord) *autonomav1.WorkloadSnapshot {
	return &autonomav1.WorkloadSnapshot{
		CgroupId:      id.cgroupID,
		CgroupPath:    id.path,
		Namespace:     id.namespace,
		PodUid:        id.podUID,
		PodName:       id.podName,
		ContainerName: id.containerName,
		SystemdUnit:   id.systemdUnit,
		ContainerId:   id.containerID,
		Resources:     res,
		Flows:         flows,
		Signals:       signals,
	}
}

// snapshot is one cgroup's records, with the wire size of each precomputed
// so packing never re-marshals.
type snapshot struct {
	ident   identity
	res     *autonomav1.CgroupResourceDelta
	flows   []*autonomav1.FlowWindowRecord
	signals []*autonomav1.PrecursorRecord
	// Size of each record as a field of WorkloadSnapshot: tag, length and body.
	flowSize   []int
	signalSize []int
}

func (s *snapshot) addFlows(flows []harvest.Flow) {
	s.flows = make([]*autonomav1.FlowWindowRecord, len(flows))
	s.flowSize = make([]int, len(flows))
	for i := range flows {
		s.flows[i] = flowRecord(&flows[i])
		s.flowSize[i] = fieldSize(fieldSnapshotFlows, s.flows[i])
	}
}

func (s *snapshot) addSignals(events []abi.PrecursorEvent) {
	s.signals = make([]*autonomav1.PrecursorRecord, len(events))
	s.signalSize = make([]int, len(events))
	for i := range events {
		s.signals[i] = signalRecord(&events[i])
		s.signalSize[i] = fieldSize(fieldSnapshotSignals, s.signals[i])
	}
}

// fieldSize is the size of m as a length-delimited field numbered num.
func fieldSize(num protowire.Number, m proto.Message) int {
	return protowire.SizeTag(num) + protowire.SizeBytes(proto.Size(m))
}

// elemSize is the size of a WorkloadSnapshot with a body of n bytes as an
// element of ReceptorTelemetryBatch.workloads.
func elemSize(n int) int {
	return protowire.SizeTag(fieldBatchWorkloads) + protowire.SizeBytes(n)
}

// pack distributes snaps over parts so that the workloads of each part
// serialize to at most budget bytes. A snapshot stays whole when it fits in
// the part being filled or, failing that, in a fresh one. Only a snapshot
// larger than a whole part is split by its records. The result has at least
// one part.
func pack(snaps []*snapshot, budget int) [][]*autonomav1.WorkloadSnapshot {
	var (
		parts [][]*autonomav1.WorkloadSnapshot
		cur   []*autonomav1.WorkloadSnapshot
		used  int
	)
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, cur)
			cur, used = nil, 0
		}
	}

	for _, s := range snaps {
		whole := proto.Size(s.ident.snapshot(s.res, nil, nil))
		for _, n := range s.flowSize {
			whole += n
		}
		for _, n := range s.signalSize {
			whole += n
		}
		switch size := elemSize(whole); {
		case size <= budget-used:
			cur = append(cur, s.ident.snapshot(s.res, s.flows, s.signals))
			used += size
			continue
		case size <= budget:
			flush()
			cur = append(cur, s.ident.snapshot(s.res, s.flows, s.signals))
			used = size
			continue
		}

		// Larger than any part: fill parts with chunks of its records, flows
		// first. Every chunk repeats the metadata, only the first carries the
		// resources, and each takes at least one record so the loop ends.
		flush()
		nf, ns := len(s.flows), len(s.signals)
		fi, si := 0, 0
		for first := true; first || fi < nf || si < ns; first = false {
			res := s.res
			if !first {
				res = nil
			}
			body := proto.Size(s.ident.snapshot(res, nil, nil))
			f0, s0 := fi, si
			for fi < nf || si < ns {
				add := 0
				if fi < nf {
					add = s.flowSize[fi]
				} else {
					add = s.signalSize[si]
				}
				if fi+si > f0+s0 && elemSize(body+add) > budget {
					break
				}
				body += add
				if fi < nf {
					fi++
				} else {
					si++
				}
			}
			cur = append(cur, s.ident.snapshot(res, s.flows[f0:fi:fi], s.signals[s0:si:si]))
			used = elemSize(body)
			if fi < nf || si < ns {
				flush()
			}
		}
	}
	flush()
	if len(parts) == 0 {
		parts = append(parts, nil)
	}
	return parts
}

// flowRecord converts one harvested flow to its wire record.
func flowRecord(f *harvest.Flow) *autonomav1.FlowWindowRecord {
	k, m := &f.Key, &f.Metrics
	return &autonomav1.FlowWindowRecord{
		Direction:        autonomav1.Direction(k.Direction),
		Protocol:         autonomav1.Protocol(k.Protocol),
		Family:           autonomav1.Family(k.Family),
		RemoteIp:         wireIP(k.Family, k.RemoteIP),
		RemotePort:       uint32(k.RemotePort),
		LocalPort:        uint32(k.LocalPort),
		TxBytes:          m.TxBytes,
		RxBytes:          m.RxBytes,
		TxPackets:        m.TxPackets,
		RxPackets:        m.RxPackets,
		ConnectSuccesses: m.ConnectSuccesses,
		ConnectFailures:  m.ConnectFailures,
		ConnectAttempts:  m.ConnectAttempts,
		ActiveCloses:     m.ActiveCloses,
		SrttSumUs:        m.SrttSumUs,
		SrttMinUs:        m.SrttMinUs,
		SrttMaxUs:        m.SrttMaxUs,
		SrttSamples:      m.SrttSamples,
		Retransmits:      m.Retransmits,
	}
}

// signalRecord converts one precursor event to its wire record.
func signalRecord(ev *abi.PrecursorEvent) *autonomav1.PrecursorRecord {
	return &autonomav1.PrecursorRecord{
		MonoNs:     ev.KtimeNs,
		Kind:       signalKind(ev.SignalKind),
		Direction:  autonomav1.Direction(ev.Direction),
		Protocol:   autonomav1.Protocol(ev.Protocol),
		Family:     autonomav1.Family(ev.Family),
		RemoteIp:   wireIP(ev.Family, ev.RemoteIP),
		RemotePort: uint32(ev.RemotePort),
		LocalPort:  uint32(ev.LocalPort),
		ReasonCode: ev.ReasonCode,
	}
}

// signalKind maps the kernel's signal kind; an unknown one is reported as
// unspecified instead of an enum value nucleusd cannot name.
func signalKind(k uint8) autonomav1.SignalKind {
	switch k {
	case abi.SignalZeroWinLocal:
		return autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_LOCAL
	case abi.SignalZeroWinRemote:
		return autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_REMOTE
	case abi.SignalSkbDrop:
		return autonomav1.SignalKind_SIGNAL_SKB_DROP
	case abi.SignalListenOverflow:
		return autonomav1.SignalKind_SIGNAL_LISTEN_OVERFLOW
	case abi.SignalConnectFailure:
		return autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE
	}
	return autonomav1.SignalKind_SIGNAL_KIND_UNSPECIFIED
}

// wireIP returns the address as the wire carries it: 4 bytes for AF_INET
// (the kernel key holds it v4-mapped), 16 for AF_INET6, none for an event
// without an address.
func wireIP(family uint8, ip [16]byte) []byte {
	switch family {
	case 2:
		return slices.Clone(ip[12:])
	case 10:
		return slices.Clone(ip[:])
	}
	return nil
}
