// Package diag serves the optional local read-only diagnostic HTTP API over a
// Unix domain socket (SRS FR-4.3), plus a typed client consumed by receptorctl.
package diag

import (
	"net/netip"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// DefaultSocketPath is the default Unix domain socket path for receptord's
// local diagnostic endpoint (SRS FR-4.3).
const DefaultSocketPath = "/run/autonoma/receptord.sock"

// StaticInfo is the node and sensor metadata known once receptord starts.
type StaticInfo struct {
	Version         string
	NodeName        string
	KernelRelease   string
	FlowMapCapacity uint32
	LoadedPrograms  []string
	SkippedPrograms []string
	// InitialFeatures are kernel features probed at startup (e.g.
	// FEATURE_SKB_DROP_REASON) before any cgroup sample is read.
	InitialFeatures []autonomav1.Feature
}

// WindowUpdate carries the data produced by one completed harvest tick.
// When Batches is non-empty, window bounds, boot time, self-health, and
// workloads (re-assembled across split parts) are extracted from Batches.
// Otherwise BootTimeUnixNs, WindowStartMono, WindowEndMono, Health, and
// Workloads are used directly.
type WindowUpdate struct {
	HarvestTime   time.Time
	FlushInterval time.Duration
	DrainPath     string
	Batches       []*autonomav1.ReceptorTelemetryBatch

	BootTimeUnixNs  uint64
	WindowStartMono uint64
	WindowEndMono   uint64
	Health          *autonomav1.ReceptorSelfHealth
	Workloads       []*autonomav1.WorkloadSnapshot
}

// HealthResponse is returned by GET /v1/health.
type HealthResponse struct {
	ReceptordVersion  string             `json:"receptord_version"`
	NodeName          string             `json:"node_name"`
	KernelRelease     string             `json:"kernel_release"`
	DrainPath         string             `json:"drain_path,omitempty"`
	FlushIntervalMs   int64              `json:"flush_interval_ms,omitempty"`
	HarvestWindows    uint64             `json:"harvest_windows"`
	LastHarvestTime   string             `json:"last_harvest_time,omitempty"`
	WindowStartMonoNs uint64             `json:"window_start_mono_ns"`
	WindowEndMonoNs   uint64             `json:"window_end_mono_ns"`
	BootTimeUnixNs    uint64             `json:"boot_time_unix_ns"`
	TrackedCgroups    uint32             `json:"tracked_cgroups"`
	FlowMap           FlowMapUtilization `json:"flow_map"`
	LostEvents        LostEventCounters  `json:"lost_events"`
}

// FlowMapUtilization summarizes per-epoch BPF flow map usage.
type FlowMapUtilization struct {
	ActiveEntries uint32  `json:"active_entries"`
	Capacity      uint32  `json:"capacity"`
	Utilization   float64 `json:"utilization"`
}

// LostEventCounters reports cumulative dropped, filtered, or rate-limited events.
type LostEventCounters struct {
	RingbufEventsDropped       uint64 `json:"ringbuf_events_dropped"`
	GrpcBatchesDropped         uint64 `json:"grpc_batches_dropped"`
	SkbEventsFiltered          uint64 `json:"skb_events_filtered"`
	SockCtxMisses              uint64 `json:"sock_ctx_misses"`
	PrecursorEventsRatelimited uint64 `json:"precursor_events_ratelimited"`
}

// FeaturesResponse is returned by GET /v1/features.
type FeaturesResponse struct {
	ActiveFeatures  []string `json:"active_features"`
	LoadedPrograms  []string `json:"loaded_programs"`
	SkippedPrograms []string `json:"skipped_programs"`
}

// FlowsResponse is returned by GET /v1/flows.
type FlowsResponse struct {
	BootTimeUnixNs    uint64             `json:"boot_time_unix_ns"`
	WindowStartMonoNs uint64             `json:"window_start_mono_ns"`
	WindowEndMonoNs   uint64             `json:"window_end_mono_ns"`
	LastHarvestTime   string             `json:"last_harvest_time,omitempty"`
	Workloads         []WorkloadSnapshot `json:"workloads"`
}

// WorkloadSnapshot is one cgroup's flow, signal, and resource dump for the
// latest harvest window.
type WorkloadSnapshot struct {
	CgroupID      uint64               `json:"cgroup_id"`
	CgroupPath    string               `json:"cgroup_path,omitempty"`
	Namespace     string               `json:"namespace,omitempty"`
	PodUID        string               `json:"pod_uid,omitempty"`
	PodName       string               `json:"pod_name,omitempty"`
	ContainerID   string               `json:"container_id,omitempty"`
	ContainerName string               `json:"container_name,omitempty"`
	SystemdUnit   string               `json:"systemd_unit,omitempty"`
	Resources     *CgroupResourceDelta `json:"resources,omitempty"`
	Flows         []FlowRecord         `json:"flows"`
	Signals       []PrecursorRecord    `json:"signals"`
}

// CgroupResourceDelta is the JSON representation of autonomav1.CgroupResourceDelta.
type CgroupResourceDelta struct {
	SampleMonoNs             uint64 `json:"sample_mono_ns"`
	CPUUsageDeltaUsec        uint64 `json:"cpu_usage_delta_usec"`
	CPUThrottledDeltaUsec    uint64 `json:"cpu_throttled_delta_usec"`
	CPUNrThrottledDelta      uint64 `json:"cpu_nr_throttled_delta"`
	MemoryCurrentBytes       uint64 `json:"memory_current_bytes"`
	MemoryPeakBytes          uint64 `json:"memory_peak_bytes"`
	MemoryHighEventsDelta    uint64 `json:"memory_high_events_delta"`
	MemoryMaxEventsDelta     uint64 `json:"memory_max_events_delta"`
	MemoryOOMEventsDelta     uint64 `json:"memory_oom_events_delta"`
	MemoryOOMKillEventsDelta uint64 `json:"memory_oom_kill_events_delta"`
	PSICPUSomeDeltaUsec      uint64 `json:"psi_cpu_some_delta_usec"`
	PSICPUFullDeltaUsec      uint64 `json:"psi_cpu_full_delta_usec"`
	PSIMemSomeDeltaUsec      uint64 `json:"psi_mem_some_delta_usec"`
	PSIMemFullDeltaUsec      uint64 `json:"psi_mem_full_delta_usec"`
	PSIIOSomeDeltaUsec       uint64 `json:"psi_io_some_delta_usec"`
	PSIIOFullDeltaUsec       uint64 `json:"psi_io_full_delta_usec"`
}

// FlowRecord is the JSON representation of autonomav1.FlowWindowRecord.
type FlowRecord struct {
	Direction        string `json:"direction"`
	Protocol         string `json:"protocol"`
	Family           string `json:"family"`
	RemoteIP         string `json:"remote_ip,omitempty"`
	RemotePort       uint32 `json:"remote_port"`
	LocalPort        uint32 `json:"local_port"`
	TxBytes          uint64 `json:"tx_bytes"`
	RxBytes          uint64 `json:"rx_bytes"`
	TxPackets        uint64 `json:"tx_packets"`
	RxPackets        uint64 `json:"rx_packets"`
	ConnectAttempts  uint32 `json:"connect_attempts"`
	ConnectSuccesses uint32 `json:"connect_successes"`
	ConnectFailures  uint32 `json:"connect_failures"`
	ActiveCloses     uint32 `json:"active_closes"`
	SrttSumUs        uint64 `json:"srtt_sum_us"`
	SrttMinUs        uint32 `json:"srtt_min_us"`
	SrttMaxUs        uint32 `json:"srtt_max_us"`
	SrttSamples      uint32 `json:"srtt_samples"`
	Retransmits      uint32 `json:"retransmits"`
}

// PrecursorRecord is the JSON representation of autonomav1.PrecursorRecord.
type PrecursorRecord struct {
	MonoNs     uint64 `json:"mono_ns"`
	Kind       string `json:"kind"`
	Direction  string `json:"direction"`
	Protocol   string `json:"protocol"`
	Family     string `json:"family"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort uint32 `json:"remote_port"`
	LocalPort  uint32 `json:"local_port"`
	ReasonCode uint32 `json:"reason_code"`
}

func formatIP(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return ""
	}
	return addr.Unmap().String()
}

func directionString(d autonomav1.Direction) string {
	switch d {
	case autonomav1.Direction_DIRECTION_INGRESS:
		return "INGRESS"
	case autonomav1.Direction_DIRECTION_EGRESS:
		return "EGRESS"
	default:
		return "UNSPECIFIED"
	}
}

func protocolString(p autonomav1.Protocol) string {
	switch p {
	case autonomav1.Protocol_PROTOCOL_TCP:
		return "TCP"
	case autonomav1.Protocol_PROTOCOL_UDP:
		return "UDP"
	default:
		return "UNSPECIFIED"
	}
}

func familyString(f autonomav1.Family) string {
	switch f {
	case autonomav1.Family_FAMILY_IPV4:
		return "IPv4"
	case autonomav1.Family_FAMILY_IPV6:
		return "IPv6"
	default:
		return "UNSPECIFIED"
	}
}

func signalKindString(k autonomav1.SignalKind) string {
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
	default:
		return "UNSPECIFIED"
	}
}

func featureNames(feats []autonomav1.Feature) []string {
	out := make([]string, 0, len(feats))
	for _, f := range feats {
		out = append(out, f.String())
	}
	return out
}
