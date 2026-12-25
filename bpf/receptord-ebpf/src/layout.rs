//! Plan-local ABI that is not part of docs/SRS.md §5.2.
//!
//! `KernelLayout` carries kernel struct field locations, resolved by userspace
//! from `/sys/kernel/btf/vmlinux`, into the object through the
//! `RECEPTOR_CONFIG` `.rodata` global. `GateObservation` is what the Phase-0
//! gate programs write back. Go mirrors all of it in `internal/abi/layout.go`;
//! see `abi.rs` for the layout rules.

use crate::abi::assert_layout;

/// Location of one kernel struct member relative to its root type.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FieldLoc {
    /// Byte offset from the root type's start (the byte holding the first bit
    /// for bitfields).
    pub offset: u32, // 0..4
    /// Bitfields: bit position inside that byte (little-endian); 0 otherwise.
    pub bit_shift: u8, // 4..5
    /// 0 = not a bitfield; 1..=8 = bitfield width (never straddles a byte).
    pub bit_size: u8, // 5..6
    /// Byte size of a non-bitfield member (1, 2, 4, 8 or 16); 1 for bitfields.
    pub size: u8, // 6..7
    /// 1 = resolved.
    pub present: u8, // 7..8
}

assert_layout!(FieldLoc, size = 8, {
    offset = 0,
    bit_shift = 4,
    bit_size = 5,
    size = 6,
    present = 7,
});

/// 29 `FieldLoc` values in a fixed order, grouped by root type. The kernel
/// side indexes it by field, so the order is part of the ABI.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct KernelLayout {
    // Root `sock`; paths are `__sk_common.skc_*` unless noted.
    pub sk_family: FieldLoc,
    pub sk_state: FieldLoc,
    pub sk_num: FieldLoc,
    pub sk_dport: FieldLoc,
    pub sk_daddr: FieldLoc,
    pub sk_v6_daddr: FieldLoc,
    pub sk_cgroup: FieldLoc, // sk_cgrp_data.cgroup
    pub sk_userlocks: FieldLoc,
    pub sk_err: FieldLoc,
    pub sk_ack_backlog: FieldLoc,
    pub sk_max_ack_backlog: FieldLoc,
    pub sk_protocol: FieldLoc,
    // Root `cgroup`.
    pub cgroup_kn: FieldLoc, // kn
    // Root `kernfs_node`.
    pub kn_id: FieldLoc, // id
    // Root `tcp_sock`.
    pub tp_srtt_us: FieldLoc,        // srtt_us
    pub tp_snd_wnd: FieldLoc,        // snd_wnd
    pub tp_rcv_wnd: FieldLoc,        // rcv_wnd
    pub tp_bytes_acked: FieldLoc,    // bytes_acked
    pub tp_bytes_received: FieldLoc, // bytes_received
    pub tp_segs_in: FieldLoc,        // segs_in
    pub tp_segs_out: FieldLoc,       // segs_out
    // Root `inet_connection_sock`.
    pub icsk_accept_qlen: FieldLoc, // icsk_accept_queue.qlen
    // Root `msghdr`.
    pub msg_name: FieldLoc,    // msg_name
    pub msg_namelen: FieldLoc, // msg_namelen
    // Root `sk_buff`.
    pub skb_head: FieldLoc,             // head
    pub skb_network_header: FieldLoc,   // network_header
    pub skb_transport_header: FieldLoc, // transport_header
    pub skb_sk: FieldLoc,               // sk
    pub skb_protocol: FieldLoc,         // protocol
}

assert_layout!(KernelLayout, size = 232, {
    sk_family = 0,
    sk_state = 8,
    sk_num = 16,
    sk_dport = 24,
    sk_daddr = 32,
    sk_v6_daddr = 40,
    sk_cgroup = 48,
    sk_userlocks = 56,
    sk_err = 64,
    sk_ack_backlog = 72,
    sk_max_ack_backlog = 80,
    sk_protocol = 88,
    cgroup_kn = 96,
    kn_id = 104,
    tp_srtt_us = 112,
    tp_snd_wnd = 120,
    tp_rcv_wnd = 128,
    tp_bytes_acked = 136,
    tp_bytes_received = 144,
    tp_segs_in = 152,
    tp_segs_out = 160,
    icsk_accept_qlen = 168,
    msg_name = 176,
    msg_namelen = 184,
    skb_head = 192,
    skb_network_header = 200,
    skb_transport_header = 208,
    skb_sk = 216,
    skb_protocol = 224,
});

/// The `.rodata` global `RECEPTOR_CONFIG`, rewritten by userspace before load.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ReceptorConfig {
    pub layout: KernelLayout,        // 0..232
    pub ratelimit_rate_per_sec: u32, // 232..236 : 0 = default (2000/s/CPU), u32::MAX = disabled
    pub ratelimit_burst: u32,        // 236..240 : 0 = default (256)
}

assert_layout!(ReceptorConfig, size = 240, {
    layout = 0,
    ratelimit_rate_per_sec = 232,
    ratelimit_burst = 236,
});

/// What a gate program records about the socket it ran on. Used only by
/// objects built with the `gate` feature.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct GateObservation {
    pub cgroup_id: u64,   // 0..8
    pub bytes_acked: u64, // 8..16
    pub daddr6: [u8; 16], // 16..32
    pub daddr4: u32,      // 32..36 : network byte order, as stored by the kernel
    pub srtt_us: u32,     // 36..40 : already >> 3
    pub segs_out: u32,    // 40..44
    pub snd_wnd: u32,     // 44..48
    pub rcv_wnd: u32,     // 48..52
    pub family: u16,      // 52..54
    pub num: u16,         // 54..56 : host order
    pub dport: u16,       // 56..58 : host order
    pub userlocks: u8,    // 58..59
    pub hits: u8,         // 59..60 : saturating write count
    pub _pad: u32,        // 60..64
}

assert_layout!(GateObservation, size = 64, {
    cgroup_id = 0,
    bytes_acked = 8,
    daddr6 = 16,
    daddr4 = 32,
    srtt_us = 36,
    segs_out = 40,
    snd_wnd = 44,
    rcv_wnd = 48,
    family = 52,
    num = 54,
    dport = 56,
    userlocks = 58,
    hits = 59,
    _pad = 60,
});
