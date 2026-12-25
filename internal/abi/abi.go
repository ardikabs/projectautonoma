// Package abi is the Go side of the binary contract shared with the BPF
// object in bpf/receptord-ebpf. Every type here mirrors a #[repr(C)] struct in
// bpf/receptord-ebpf/src/abi.rs or layout.rs byte for byte: same size, same
// field offsets, no implicit padding (explicit Pad fields are always zero).
//
// The six map key/value types follow docs/SRS.md §5.2; their sizes and offsets
// are asserted in abi_test.go and, on the Rust side, with const assertions.
package abi

// Flow direction as stored in FlowKey.Direction and PrecursorEvent.Direction.
const (
	DirectionUnspecified = 0
	DirectionIngress     = 1
	DirectionEgress      = 2
)

// PrecursorEvent.SignalKind values.
const (
	SignalZeroWinLocal   = 1
	SignalZeroWinRemote  = 2
	SignalSkbDrop        = 3
	SignalListenOverflow = 4
	SignalConnectFailure = 5
)

// PrecursorEvent.ReasonCode values for SignalListenOverflow (SRS FR-2.2).
const (
	ListenOverflowAcceptQueue = 1
	ListenOverflowSynQueue    = 2
)

// SockCtx.Flags bits.
const (
	// SockCtxAttemptRecorded: the socket's connect() attempt was counted at
	// CLOSE -> SYN_SENT.
	SockCtxAttemptRecorded = 1
	// SockCtxZWLocalActive: a SignalZeroWinLocal edge was emitted and has not
	// re-armed yet.
	SockCtxZWLocalActive = 2
	// SockCtxZWRemoteActive: a SignalZeroWinRemote edge was emitted and has
	// not re-armed yet.
	SockCtxZWRemoteActive = 4
	// SockCtxDirectionSet: Key (and with it the direction) and the counter
	// snapshots are set. A SockCtx the kernel just created is all zero, so
	// this bit tells a new entry from an initialised one.
	SockCtxDirectionSet = 8
	// SockCtxInConnect: tcp_v4_connect or tcp_v6_connect is currently
	// executing on this socket; on_close defers synchronous connect failure
	// handling to fexit.
	SockCtxInConnect = 16
)

// FlowKey identifies a flow within an epoch map. 32 bytes.
type FlowKey struct {
	CgroupID   uint64   // 0..8: owning socket cgroup v2 kernfs id
	RemoteIP   [16]byte // 8..24: IPv6 or IPv4-mapped (::ffff:a.b.c.d)
	RemotePort uint16   // 24..26: host byte order; 0 for ingress
	LocalPort  uint16   // 26..28: service port for ingress; 0 for egress
	Protocol   uint8    // 28..29: 6 = TCP, 17 = UDP
	Direction  uint8    // 29..30: DirectionIngress or DirectionEgress
	Family     uint8    // 30..31: 2 = AF_INET, 10 = AF_INET6
	Pad        uint8    // 31..32: always 0
}

// FlowMetrics is the per-window value stored under a FlowKey. 72 bytes.
type FlowMetrics struct {
	TxBytes          uint64 // 0..8
	RxBytes          uint64 // 8..16
	TxPackets        uint64 // 16..24
	RxPackets        uint64 // 24..32
	SrttSumUs        uint64 // 32..40: sum of (srtt_us >> 3) samples
	SrttMinUs        uint32 // 40..44: valid only when SrttSamples > 0
	SrttMaxUs        uint32 // 44..48: valid only when SrttSamples > 0
	SrttSamples      uint32 // 48..52
	Retransmits      uint32 // 52..56
	ConnectAttempts  uint32 // 56..60
	ConnectSuccesses uint32 // 60..64
	ConnectFailures  uint32 // 64..68
	ActiveCloses     uint32 // 68..72
}

// SockCtx is the per-socket state kept in SOCK_CTX. 64 bytes.
type SockCtx struct {
	Key               FlowKey // 0..32: direction-resolved flow key
	LastBytesAcked    uint64  // 32..40: TCP snapshot, tx_bytes delta
	LastBytesReceived uint64  // 40..48: TCP snapshot, rx_bytes delta
	LastSegsOut       uint32  // 48..52: TCP snapshot, tx_packets delta
	LastSegsIn        uint32  // 52..56: TCP snapshot, rx_packets delta
	Flags             uint32  // 56..60: SockCtx* bits
	Pad               uint32  // 60..64
}

// PrecursorEvent is one record on the PRECURSOR_EVENTS ring buffer. 48 bytes.
type PrecursorEvent struct {
	KtimeNs    uint64   // 0..8: bpf_ktime_get_ns()
	CgroupID   uint64   // 8..16: socket-owner cgroup id (0 if no socket)
	RemoteIP   [16]byte // 16..32
	RemotePort uint16   // 32..34: actual port, no zeroing
	LocalPort  uint16   // 34..36: actual port, no zeroing
	ReasonCode uint32   // 36..40: skb_drop_reason, positive errno, or listen-overflow code
	Protocol   uint8    // 40..41: 6 = TCP, 17 = UDP
	Direction  uint8    // 41..42: DirectionIngress or DirectionEgress
	SignalKind uint8    // 42..43: one of the Signal* constants
	Family     uint8    // 43..44
	Pad        uint32   // 44..48
}

// RateLimitState is the per-CPU token bucket for precursor events. 16 bytes.
type RateLimitState struct {
	LastRefillNs uint64 // 0..8
	Tokens       uint32 // 8..12
	Pad          uint32 // 12..16
}

// ReceptorCounters are the per-CPU self-health counters. 32 bytes.
type ReceptorCounters struct {
	RingbufDropped       uint64 // 0..8: RingBuf::reserve failures
	SkbEventsFiltered    uint64 // 8..16: kfree_skb events discarded as benign
	SockCtxMisses        uint64 // 16..24: SOCK_CTX get/create failures
	PrecursorRatelimited uint64 // 24..32: suppressed events
}
