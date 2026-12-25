package diag

import (
	"cmp"
	"slices"
	"sync"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// State holds the latest read-only diagnostic snapshots updated by the agent
// on every harvest tick. It is safe for concurrent use.
type State struct {
	mu       sync.RWMutex
	info     StaticInfo
	windows  uint64
	health   HealthResponse
	features FeaturesResponse
	flows    FlowsResponse
}

// NewState initializes a diagnostic State from the daemon's startup metadata.
func NewState(info StaticInfo) *State {
	loaded := slices.Clone(info.LoadedPrograms)
	if loaded == nil {
		loaded = []string{}
	}
	slices.Sort(loaded)

	skipped := slices.Clone(info.SkippedPrograms)
	if skipped == nil {
		skipped = []string{}
	}
	slices.Sort(skipped)

	initFeats := featureNames(info.InitialFeatures)
	slices.Sort(initFeats)

	info.LoadedPrograms = loaded
	info.SkippedPrograms = skipped

	return &State{
		info: info,
		health: HealthResponse{
			ReceptordVersion: info.Version,
			NodeName:         info.NodeName,
			KernelRelease:    info.KernelRelease,
			FlowMap: FlowMapUtilization{
				Capacity: info.FlowMapCapacity,
			},
		},
		features: FeaturesResponse{
			ActiveFeatures:  initFeats,
			LoadedPrograms:  loaded,
			SkippedPrograms: skipped,
		},
		flows: FlowsResponse{
			Workloads: []WorkloadSnapshot{},
		},
	}
}

// Update records the results of a completed harvest window. It copies all
// values into immutable JSON-ready snapshots so callers retain ownership of
// any protobuf messages passed in u.
func (s *State) Update(u WindowUpdate) {
	bootNs := u.BootTimeUnixNs
	startNs := u.WindowStartMono
	endNs := u.WindowEndMono
	health := u.Health
	var protoWorkloads []*autonomav1.WorkloadSnapshot

	if len(u.Batches) > 0 {
		first := u.Batches[0]
		if bootNs == 0 {
			bootNs = first.GetBootTimeUnixNs()
		}
		if startNs == 0 {
			startNs = first.GetWindowStartMonoNs()
		}
		if endNs == 0 {
			endNs = first.GetWindowEndMonoNs()
		}
		if health == nil {
			health = first.GetSelfHealth()
		}
		for _, b := range u.Batches {
			protoWorkloads = append(protoWorkloads, b.GetWorkloads()...)
		}
	} else {
		protoWorkloads = u.Workloads
	}

	var harvestTime string
	if !u.HarvestTime.IsZero() {
		harvestTime = u.HarvestTime.UTC().Format(time.RFC3339Nano)
	}

	workloads := convertWorkloads(protoWorkloads)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.windows++

	flowCap := s.info.FlowMapCapacity
	var activeFlows uint32
	var trackedCgroups uint32
	var lost LostEventCounters
	var activeFeats []string

	if health != nil {
		if health.GetFlowMapCapacity() > 0 {
			flowCap = health.GetFlowMapCapacity()
		}
		activeFlows = health.GetActiveFlowEntries()
		trackedCgroups = health.GetTrackedCgroups()
		lost = LostEventCounters{
			RingbufEventsDropped:       health.GetRingbufEventsDropped(),
			GrpcBatchesDropped:         health.GetGrpcBatchesDropped(),
			SkbEventsFiltered:          health.GetSkbEventsFiltered(),
			SockCtxMisses:              health.GetSockCtxMisses(),
			PrecursorEventsRatelimited: health.GetPrecursorEventsRatelimited(),
		}
		activeFeats = featureNames(health.GetActiveFeatures())
		slices.Sort(activeFeats)
	} else {
		activeFeats = slices.Clone(s.features.ActiveFeatures)
	}

	var util float64
	if flowCap > 0 {
		util = float64(activeFlows) / float64(flowCap)
	}

	s.health = HealthResponse{
		ReceptordVersion:  s.info.Version,
		NodeName:          s.info.NodeName,
		KernelRelease:     s.info.KernelRelease,
		DrainPath:         u.DrainPath,
		FlushIntervalMs:   u.FlushInterval.Milliseconds(),
		HarvestWindows:    s.windows,
		LastHarvestTime:   harvestTime,
		WindowStartMonoNs: startNs,
		WindowEndMonoNs:   endNs,
		BootTimeUnixNs:    bootNs,
		TrackedCgroups:    trackedCgroups,
		FlowMap: FlowMapUtilization{
			ActiveEntries: activeFlows,
			Capacity:      flowCap,
			Utilization:   util,
		},
		LostEvents: lost,
	}

	s.features = FeaturesResponse{
		ActiveFeatures:  activeFeats,
		LoadedPrograms:  slices.Clone(s.info.LoadedPrograms),
		SkippedPrograms: slices.Clone(s.info.SkippedPrograms),
	}

	s.flows = FlowsResponse{
		BootTimeUnixNs:    bootNs,
		WindowStartMonoNs: startNs,
		WindowEndMonoNs:   endNs,
		LastHarvestTime:   harvestTime,
		Workloads:         workloads,
	}
}

// Health returns a snapshot of GET /v1/health.
func (s *State) Health() HealthResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.health
}

// Features returns a snapshot of GET /v1/features.
func (s *State) Features() FeaturesResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return FeaturesResponse{
		ActiveFeatures:  slices.Clone(s.features.ActiveFeatures),
		LoadedPrograms:  slices.Clone(s.features.LoadedPrograms),
		SkippedPrograms: slices.Clone(s.features.SkippedPrograms),
	}
}

// Flows returns a snapshot of GET /v1/flows.
func (s *State) Flows() FlowsResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.flows
	out.Workloads = slices.Clone(s.flows.Workloads)
	return out
}

// convertWorkloads converts protobuf WorkloadSnapshots into JSON snapshots,
// merging chunks with the same CgroupId when a hot workload was split across
// batch parts.
func convertWorkloads(src []*autonomav1.WorkloadSnapshot) []WorkloadSnapshot {
	if len(src) == 0 {
		return []WorkloadSnapshot{}
	}
	byID := make(map[uint64]*WorkloadSnapshot, len(src))
	for _, w := range src {
		if w == nil {
			continue
		}
		dst, ok := byID[w.GetCgroupId()]
		if !ok {
			dst = &WorkloadSnapshot{
				CgroupID:      w.GetCgroupId(),
				CgroupPath:    w.GetCgroupPath(),
				Namespace:     w.GetNamespace(),
				PodUID:        w.GetPodUid(),
				PodName:       w.GetPodName(),
				ContainerID:   w.GetContainerId(),
				ContainerName: w.GetContainerName(),
				SystemdUnit:   w.GetSystemdUnit(),
				Flows:         []FlowRecord{},
				Signals:       []PrecursorRecord{},
			}
			byID[w.GetCgroupId()] = dst
		}
		if dst.Resources == nil && w.GetResources() != nil {
			dst.Resources = convertResources(w.GetResources())
		}
		for _, f := range w.GetFlows() {
			dst.Flows = append(dst.Flows, convertFlow(f))
		}
		for _, sig := range w.GetSignals() {
			dst.Signals = append(dst.Signals, convertSignal(sig))
		}
	}

	out := make([]WorkloadSnapshot, 0, len(byID))
	for _, w := range byID {
		out = append(out, *w)
	}
	slices.SortFunc(out, func(a, b WorkloadSnapshot) int {
		return cmp.Compare(a.CgroupID, b.CgroupID)
	})
	return out
}

func convertResources(r *autonomav1.CgroupResourceDelta) *CgroupResourceDelta {
	if r == nil {
		return nil
	}
	return &CgroupResourceDelta{
		SampleMonoNs:             r.GetSampleMonoNs(),
		CPUUsageDeltaUsec:        r.GetCpuUsageDeltaUsec(),
		CPUThrottledDeltaUsec:    r.GetCpuThrottledDeltaUsec(),
		CPUNrThrottledDelta:      r.GetCpuNrThrottledDelta(),
		MemoryCurrentBytes:       r.GetMemoryCurrentBytes(),
		MemoryPeakBytes:          r.GetMemoryPeakBytes(),
		MemoryHighEventsDelta:    r.GetMemoryHighEventsDelta(),
		MemoryMaxEventsDelta:     r.GetMemoryMaxEventsDelta(),
		MemoryOOMEventsDelta:     r.GetMemoryOomEventsDelta(),
		MemoryOOMKillEventsDelta: r.GetMemoryOomKillEventsDelta(),
		PSICPUSomeDeltaUsec:      r.GetPsiCpuSomeDeltaUsec(),
		PSICPUFullDeltaUsec:      r.GetPsiCpuFullDeltaUsec(),
		PSIMemSomeDeltaUsec:      r.GetPsiMemSomeDeltaUsec(),
		PSIMemFullDeltaUsec:      r.GetPsiMemFullDeltaUsec(),
		PSIIOSomeDeltaUsec:       r.GetPsiIoSomeDeltaUsec(),
		PSIIOFullDeltaUsec:       r.GetPsiIoFullDeltaUsec(),
	}
}

func convertFlow(f *autonomav1.FlowWindowRecord) FlowRecord {
	return FlowRecord{
		Direction:        directionString(f.GetDirection()),
		Protocol:         protocolString(f.GetProtocol()),
		Family:           familyString(f.GetFamily()),
		RemoteIP:         formatIP(f.GetRemoteIp()),
		RemotePort:       f.GetRemotePort(),
		LocalPort:        f.GetLocalPort(),
		TxBytes:          f.GetTxBytes(),
		RxBytes:          f.GetRxBytes(),
		TxPackets:        f.GetTxPackets(),
		RxPackets:        f.GetRxPackets(),
		ConnectAttempts:  f.GetConnectAttempts(),
		ConnectSuccesses: f.GetConnectSuccesses(),
		ConnectFailures:  f.GetConnectFailures(),
		ActiveCloses:     f.GetActiveCloses(),
		SrttSumUs:        f.GetSrttSumUs(),
		SrttMinUs:        f.GetSrttMinUs(),
		SrttMaxUs:        f.GetSrttMaxUs(),
		SrttSamples:      f.GetSrttSamples(),
		Retransmits:      f.GetRetransmits(),
	}
}

func convertSignal(sig *autonomav1.PrecursorRecord) PrecursorRecord {
	return PrecursorRecord{
		MonoNs:     sig.GetMonoNs(),
		Kind:       signalKindString(sig.GetKind()),
		Direction:  directionString(sig.GetDirection()),
		Protocol:   protocolString(sig.GetProtocol()),
		Family:     familyString(sig.GetFamily()),
		RemoteIP:   formatIP(sig.GetRemoteIp()),
		RemotePort: sig.GetRemotePort(),
		LocalPort:  sig.GetLocalPort(),
		ReasonCode: sig.GetReasonCode(),
	}
}
