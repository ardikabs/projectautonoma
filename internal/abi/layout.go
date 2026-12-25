package abi

// Plan-local ABI, not part of docs/SRS.md §5.2. KernelLayout is how userspace
// hands kernel struct field locations (resolved from /sys/kernel/btf/vmlinux)
// to the BPF object through the RECEPTOR_CONFIG .rodata global; GateObservation
// is what the Phase-0 gate programs write back. Both must match
// bpf/receptord-ebpf/src/layout.rs byte for byte.

// FieldLoc locates one kernel struct member relative to its root type.
// 8 bytes.
type FieldLoc struct {
	Offset   uint32 // byte offset from the root type's start (byte holding the first bit for bitfields)
	BitShift uint8  // bitfields: bit position inside that byte (little-endian); 0 otherwise
	BitSize  uint8  // 0 = not a bitfield; 1..=8 = bitfield width (never straddles a byte)
	Size     uint8  // byte size of a non-bitfield member (1, 2, 4, 8 or 16); 1 for bitfields
	Present  uint8  // 1 = resolved
}

// KernelLayout is 29 FieldLoc values in a fixed order, grouped by root type.
// The kernel side indexes it by field, so the order is part of the ABI.
// 232 bytes.
type KernelLayout struct {
	// Root `sock`; paths are __sk_common.skc_* unless noted.
	SkFamily        FieldLoc
	SkState         FieldLoc
	SkNum           FieldLoc
	SkDport         FieldLoc
	SkDaddr         FieldLoc
	SkV6Daddr       FieldLoc
	SkCgroup        FieldLoc // sk_cgrp_data.cgroup
	SkUserlocks     FieldLoc
	SkErr           FieldLoc
	SkAckBacklog    FieldLoc
	SkMaxAckBacklog FieldLoc
	SkProtocol      FieldLoc

	// Root `cgroup`.
	CgroupKn FieldLoc // kn

	// Root `kernfs_node`.
	KnID FieldLoc // id

	// Root `tcp_sock`.
	TpSrttUs        FieldLoc // srtt_us
	TpSndWnd        FieldLoc // snd_wnd
	TpRcvWnd        FieldLoc // rcv_wnd
	TpBytesAcked    FieldLoc // bytes_acked
	TpBytesReceived FieldLoc // bytes_received
	TpSegsIn        FieldLoc // segs_in
	TpSegsOut       FieldLoc // segs_out

	// Root `inet_connection_sock`.
	IcskAcceptQlen FieldLoc // icsk_accept_queue.qlen

	// Root `msghdr`.
	MsgName    FieldLoc // msg_name
	MsgNamelen FieldLoc // msg_namelen

	// Root `sk_buff`.
	SkbHead            FieldLoc // head
	SkbNetworkHeader   FieldLoc // network_header
	SkbTransportHeader FieldLoc // transport_header
	SkbSk              FieldLoc // sk
	SkbProtocol        FieldLoc // protocol
}

// Per-CPU precursor rate limit defaults (docs/SRS.md FR-2.5).
const (
	DefaultRatelimitRatePerSec uint32 = 2000
	DefaultRatelimitBurst      uint32 = 256
	// RatelimitDisabled disables the per-CPU precursor token bucket when set
	// in ReceptorConfig.RatelimitRatePerSec.
	RatelimitDisabled uint32 = ^uint32(0)
)

// ReceptorConfig is the BPF object's .rodata global RECEPTOR_CONFIG, rewritten
// by userspace before load. 240 bytes.
//
// Zero values for RatelimitRatePerSec and RatelimitBurst select
// DefaultRatelimitRatePerSec (2000/s/CPU) and DefaultRatelimitBurst (256) in
// kernel space; set RatelimitRatePerSec = RatelimitDisabled to bypass rate
// limiting.
type ReceptorConfig struct {
	Layout              KernelLayout // 0..232
	RatelimitRatePerSec uint32       // 232..236
	RatelimitBurst      uint32       // 236..240
}

// GateObservation is what a Phase-0 gate program records about the socket it
// was invoked on. Used only by objects built with the `gate` feature.
// 64 bytes.
type GateObservation struct {
	CgroupID   uint64   // 0..8
	BytesAcked uint64   // 8..16
	Daddr6     [16]byte // 16..32
	Daddr4     uint32   // 32..36: network byte order, as stored by the kernel
	SrttUs     uint32   // 36..40: already >> 3
	SegsOut    uint32   // 40..44
	SndWnd     uint32   // 44..48
	RcvWnd     uint32   // 48..52
	Family     uint16   // 52..54
	Num        uint16   // 54..56: host order
	Dport      uint16   // 56..58: host order
	Userlocks  uint8    // 58..59
	Hits       uint8    // 59..60: saturating write count
	Pad        uint32   // 60..64
}
