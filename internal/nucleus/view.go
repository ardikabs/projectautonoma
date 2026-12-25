package nucleus

import (
	"net"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// The view types are the JSON the HTTP API serves. They are plain values
// copied out of the store under its lock, so a caller never races with Ingest.

// WorkloadView is one cgroup on one node as GET /v1/workloads reports it.
type WorkloadView struct {
	Node        string         `json:"node"`
	CgroupID    uint64         `json:"cgroup_id"`
	CgroupPath  string         `json:"cgroup_path"`
	Namespace   string         `json:"namespace"`
	PodUID      string         `json:"pod_uid"`
	Pod         string         `json:"pod"`
	Container   string         `json:"container"`
	ContainerID string         `json:"container_id"`
	SystemdUnit string         `json:"systemd_unit"`
	LastSeen    time.Time      `json:"last_seen"`
	Resources   *ResourcesView `json:"resources"` // null on first sighting, until a batch carries one
	Endpoints   []EndpointView `json:"endpoints"`
	Signals     []SignalView   `json:"signals"` // oldest first
}

// ResourcesView is the latest CgroupResourceDelta a workload sent. Every field
// except memory_current_bytes and memory_peak_bytes is the delta over the last
// window before that batch (receptord samples a tracked cgroup every window,
// so the delta never spans the windows the cgroup was absent from); the two
// memory fields are instantaneous at the end of that window. A view is never
// modified after it is built, so the store shares it with readers.
type ResourcesView struct {
	CPUUsageDeltaUsec        uint64 `json:"cpu_usage_delta_usec"`
	CPUThrottledDeltaUsec    uint64 `json:"cpu_throttled_delta_usec"`
	CPUNrThrottledDelta      uint64 `json:"cpu_nr_throttled_delta"`
	MemoryCurrentBytes       uint64 `json:"memory_current_bytes"`
	MemoryPeakBytes          uint64 `json:"memory_peak_bytes"`
	MemoryHighEventsDelta    uint64 `json:"memory_high_events_delta"`
	MemoryOOMEventsDelta     uint64 `json:"memory_oom_events_delta"`
	MemoryMaxEventsDelta     uint64 `json:"memory_max_events_delta"`
	MemoryOOMKillEventsDelta uint64 `json:"memory_oom_kill_events_delta"`
	PSICPUSomeDeltaUsec      uint64 `json:"psi_cpu_some_delta_usec"`
	PSICPUFullDeltaUsec      uint64 `json:"psi_cpu_full_delta_usec"`
	PSIMemSomeDeltaUsec      uint64 `json:"psi_mem_some_delta_usec"`
	PSIMemFullDeltaUsec      uint64 `json:"psi_mem_full_delta_usec"`
	PSIIOSomeDeltaUsec       uint64 `json:"psi_io_some_delta_usec"`
	PSIIOFullDeltaUsec       uint64 `json:"psi_io_full_delta_usec"`
}

// EndpointView is the cumulative total of one remote endpoint of a workload.
// first_seen and last_seen are when nucleusd ingested the first and the latest
// window that carried the endpoint.
type EndpointView struct {
	Direction       string    `json:"direction"`
	Protocol        string    `json:"protocol"`
	RemoteIP        string    `json:"remote_ip"`
	RemotePort      uint32    `json:"remote_port"`
	LocalPort       uint32    `json:"local_port"`
	TxBytes         uint64    `json:"tx_bytes"`
	RxBytes         uint64    `json:"rx_bytes"`
	TxPackets       uint64    `json:"tx_packets"`
	RxPackets       uint64    `json:"rx_packets"`
	ConnectAttempts uint64    `json:"connect_attempts"`
	ConnectSuccess  uint64    `json:"connect_successes"`
	ConnectFailures uint64    `json:"connect_failures"`
	ActiveCloses    uint64    `json:"active_closes"`
	Retransmits     uint64    `json:"retransmits"`
	SRTTAvgUs       uint64    `json:"srtt_avg_us"` // total srtt_sum_us / total srtt_samples, 0 without samples
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
}

// SignalView is one precursor event. Time is the receptord event time, the
// batch's boot_time_unix_ns plus the event's mono_ns.
type SignalView struct {
	Kind       string    `json:"kind"`
	RemoteIP   string    `json:"remote_ip"`
	RemotePort uint32    `json:"remote_port"`
	ReasonCode uint32    `json:"reason_code"`
	Time       time.Time `json:"time"`
	Direction  string    `json:"direction"`
	Protocol   string    `json:"protocol"`
	LocalPort  uint32    `json:"local_port"`
}

// NodeView is one receptord as GET /v1/nodes reports it.
type NodeView struct {
	Node          string          `json:"node"`
	ReceptordVer  string          `json:"receptord_version"`
	KernelRelease string          `json:"kernel_release"`
	LastSeen      time.Time       `json:"last_seen"`
	Batches       uint64          `json:"batches"` // messages ingested; each part of a split window counts
	SelfHealth    *SelfHealthView `json:"self_health"`
}

// SelfHealthView is the latest ReceptorSelfHealth of a node. receptord counts
// from its own load, so these are not summed across batches.
type SelfHealthView struct {
	RingbufEventsDropped       uint64   `json:"ringbuf_events_dropped"`
	GRPCBatchesDropped         uint64   `json:"grpc_batches_dropped"`
	ActiveFlowEntries          uint32   `json:"active_flow_entries"`
	TrackedCgroups             uint32   `json:"tracked_cgroups"`
	SkbEventsFiltered          uint64   `json:"skb_events_filtered"`
	SockCtxMisses              uint64   `json:"sock_ctx_misses"`
	PrecursorEventsRatelimited uint64   `json:"precursor_events_ratelimited"`
	FlowMapCapacity            uint32   `json:"flow_map_capacity"`
	ActiveFeatures             []string `json:"active_features"`
}

func newResourcesView(r *autonomav1.CgroupResourceDelta) *ResourcesView {
	return &ResourcesView{
		CPUUsageDeltaUsec:        r.GetCpuUsageDeltaUsec(),
		CPUThrottledDeltaUsec:    r.GetCpuThrottledDeltaUsec(),
		CPUNrThrottledDelta:      r.GetCpuNrThrottledDelta(),
		MemoryCurrentBytes:       r.GetMemoryCurrentBytes(),
		MemoryPeakBytes:          r.GetMemoryPeakBytes(),
		MemoryHighEventsDelta:    r.GetMemoryHighEventsDelta(),
		MemoryOOMEventsDelta:     r.GetMemoryOomEventsDelta(),
		MemoryMaxEventsDelta:     r.GetMemoryMaxEventsDelta(),
		MemoryOOMKillEventsDelta: r.GetMemoryOomKillEventsDelta(),
		PSICPUSomeDeltaUsec:      r.GetPsiCpuSomeDeltaUsec(),
		PSICPUFullDeltaUsec:      r.GetPsiCpuFullDeltaUsec(),
		PSIMemSomeDeltaUsec:      r.GetPsiMemSomeDeltaUsec(),
		PSIMemFullDeltaUsec:      r.GetPsiMemFullDeltaUsec(),
		PSIIOSomeDeltaUsec:       r.GetPsiIoSomeDeltaUsec(),
		PSIIOFullDeltaUsec:       r.GetPsiIoFullDeltaUsec(),
	}
}

func newSelfHealthView(h *autonomav1.ReceptorSelfHealth) *SelfHealthView {
	features := make([]string, 0, len(h.GetActiveFeatures()))
	for _, f := range h.GetActiveFeatures() {
		features = append(features, featureName(f))
	}
	return &SelfHealthView{
		RingbufEventsDropped:       h.GetRingbufEventsDropped(),
		GRPCBatchesDropped:         h.GetGrpcBatchesDropped(),
		ActiveFlowEntries:          h.GetActiveFlowEntries(),
		TrackedCgroups:             h.GetTrackedCgroups(),
		SkbEventsFiltered:          h.GetSkbEventsFiltered(),
		SockCtxMisses:              h.GetSockCtxMisses(),
		PrecursorEventsRatelimited: h.GetPrecursorEventsRatelimited(),
		FlowMapCapacity:            h.GetFlowMapCapacity(),
		ActiveFeatures:             features,
	}
}

// newSignalView converts a precursor record. bootTimeNs is the batch's
// boot_time_unix_ns, which turns the record's CLOCK_MONOTONIC stamp into
// wall time.
func newSignalView(p *autonomav1.PrecursorRecord, bootTimeNs uint64) SignalView {
	return SignalView{
		Kind:       signalKindName(p.GetKind()),
		RemoteIP:   ipString(p.GetRemoteIp()),
		RemotePort: p.GetRemotePort(),
		ReasonCode: p.GetReasonCode(),
		Time:       time.Unix(0, int64(bootTimeNs+p.GetMonoNs())).UTC(),
		Direction:  directionName(p.GetDirection()),
		Protocol:   protocolName(p.GetProtocol()),
		LocalPort:  p.GetLocalPort(),
	}
}

// ipString renders a remote_ip field: 4 bytes for IPv4, 16 for IPv6, empty
// when the event has no peer. An IPv4-mapped IPv6 address prints as IPv4.
func ipString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return net.IP(b).String()
}

func directionName(d autonomav1.Direction) string {
	switch d {
	case autonomav1.Direction_DIRECTION_INGRESS:
		return "INGRESS"
	case autonomav1.Direction_DIRECTION_EGRESS:
		return "EGRESS"
	}
	return "UNSPECIFIED"
}

func protocolName(p autonomav1.Protocol) string {
	switch p {
	case autonomav1.Protocol_PROTOCOL_TCP:
		return "TCP"
	case autonomav1.Protocol_PROTOCOL_UDP:
		return "UDP"
	}
	return "UNSPECIFIED"
}

func signalKindName(k autonomav1.SignalKind) string {
	switch k {
	case autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_LOCAL:
		return "ZERO_WINDOW_LOCAL"
	case autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_REMOTE:
		return "ZERO_WINDOW_REMOTE"
	case autonomav1.SignalKind_SIGNAL_SKB_DROP:
		return "SKB_DROP"
	case autonomav1.SignalKind_SIGNAL_LISTEN_OVERFLOW:
		return "LISTEN_OVERFLOW"
	case autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE:
		return "CONNECT_FAILURE"
	}
	return "UNSPECIFIED"
}

func featureName(f autonomav1.Feature) string {
	switch f {
	case autonomav1.Feature_FEATURE_SKB_DROP_REASON:
		return "SKB_DROP_REASON"
	case autonomav1.Feature_FEATURE_MEMORY_PEAK:
		return "MEMORY_PEAK"
	case autonomav1.Feature_FEATURE_PSI:
		return "PSI"
	case autonomav1.Feature_FEATURE_PSI_CPU_FULL:
		return "PSI_CPU_FULL"
	}
	return "UNSPECIFIED"
}
