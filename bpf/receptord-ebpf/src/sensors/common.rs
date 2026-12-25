//! Helpers shared by the TCP and UDP sensors: socket ownership, flow keys,
//! direction, the epoch flow maps, `SOCK_CTX` and the event ring buffer.
//!
//! Every kernel field is read through `kread` at a location injected by
//! userspace; see `kread.rs` for the reader rules. The pure parts (address
//! forms, the FR-1.5 port rule) live in `receptord_logic`, where they are
//! unit tested on the host.

use core::ptr;

use aya_ebpf::{
    bindings::{BPF_NOEXIST, BPF_SK_STORAGE_GET_F_CREATE},
    btf_maps::LruPerCpuHashMap,
    helpers::generated::{bpf_sk_storage_delete, bpf_sk_storage_get},
};

pub use receptord_logic::{AF_INET, AF_INET6};
use receptord_logic::{
    ip_udp_source, key_ports, ratelimit_allow, v4_mapped, v6_key_family, Peer, IP_PREFIX,
    SOCKADDR_IN6_BYTES, SOCKADDR_IN_BYTES, SOCKADDR_MIN_LEN,
};

use crate::{
    abi::{
        FlowKey, FlowMetrics, PrecursorEvent, ReceptorCounters, SockCtx, DIRECTION_EGRESS,
        DIRECTION_INGRESS,
    },
    kread::{read_bits, read_into, read_ptr, read_u16, read_u32, read_u64, read_u8},
    layout::FieldLoc,
    maps::{
        cfg_loc, cfg_ratelimit, FLOW_EPOCH, FLOW_STATS_0, FLOW_STATS_1, FLOW_STATS_ENTRIES,
        PRECURSOR_EVENTS, PRECURSOR_RATELIMIT, RECEPTOR_TELEMETRY, SOCK_CTX,
    },
};

/// `skb->network_header` / `transport_header` when not set (`(u16)~0U`).
pub const HEADER_UNSET: u16 = 0xffff;

/// Bytes at a fixed UAPI or wire-format offset, read with the same readers
/// as the injected kernel locations.
pub const fn fixed(offset: u32, size: u8) -> FieldLoc {
    FieldLoc {
        offset,
        bit_shift: 0,
        bit_size: 0,
        size,
        present: 1,
    }
}

/// `sa_family`, the first 2 bytes of any socket address.
pub const SOCKADDR_FAMILY: FieldLoc = fixed(0, SOCKADDR_MIN_LEN as u8);
/// A whole `struct sockaddr_in`, parsed by `receptord_logic::v4_name` / `tcp_v4_uaddr`.
pub const SOCKADDR_IN: FieldLoc = fixed(0, SOCKADDR_IN_BYTES as u8);
/// A `struct sockaddr_in6` through `sin6_addr`, parsed by `receptord_logic::v6_name`.
pub const SOCKADDR_IN6: FieldLoc = fixed(0, SOCKADDR_IN6_BYTES as u8);
/// The start of the IPv4 or IPv6 header, parsed by `ip_udp_source`.
const IP_HEADER: FieldLoc = fixed(0, IP_PREFIX as u8);
/// The UDP or TCP `source` port (first 2 bytes of the L4 header), network order.
const L4_SOURCE: FieldLoc = fixed(0, 2);

/// `SOCK_BINDPORT_LOCK` in `sk_userlocks`: the socket was bound to an
/// explicit (non-zero) local port (`include/net/sock.h`: `SOCK_BINDADDR_LOCK = 4`,
/// `SOCK_BINDPORT_LOCK = 8`).
const SOCK_BINDPORT_LOCK: u8 = 8;

/// All-zero `FlowMetrics`, the value a new flow entry starts from.
const ZERO_METRICS: FlowMetrics = FlowMetrics {
    tx_bytes: 0,
    rx_bytes: 0,
    tx_packets: 0,
    rx_packets: 0,
    srtt_sum_us: 0,
    srtt_min_us: 0,
    srtt_max_us: 0,
    srtt_samples: 0,
    retransmits: 0,
    connect_attempts: 0,
    connect_successes: 0,
    connect_failures: 0,
    active_closes: 0,
};

/// `sk->sk_protocol`, read with the reader its location calls for: a plain
/// `u16` on every measured kernel, an 8-bit bitfield on older ones.
#[inline(always)]
pub fn sk_protocol(sk: *const u8) -> Option<u16> {
    let loc = cfg_loc!(sk_protocol);
    if loc.bit_size != 0 {
        let Ok(v) = read_bits(sk, loc) else {
            return None;
        };
        return Some(u16::from(v));
    }
    if loc.size == 1 {
        let Ok(v) = read_u8(sk, loc) else {
            return None;
        };
        return Some(u16::from(v));
    }
    let Ok(v) = read_u16(sk, loc) else {
        return None;
    };
    Some(v)
}

/// The socket owner's cgroup v2 id, `sk->sk_cgrp_data.cgroup->kn->id`, each
/// hop read against its own root type (NFR-5: never
/// `bpf_get_current_cgroup_id()`).
#[inline(always)]
pub fn owner_cgroup(sk: *const u8) -> Option<u64> {
    let Ok(cgroup) = read_ptr(sk, cfg_loc!(sk_cgroup)) else {
        return None;
    };
    let Ok(kn) = read_ptr(cgroup, cfg_loc!(cgroup_kn)) else {
        return None;
    };
    let Ok(id) = read_u64(kn, cfg_loc!(kn_id)) else {
        return None;
    };
    Some(id)
}

/// The flow key of `sk` in direction `dir`, from the socket's peer fields.
///
/// * An `AF_INET6` socket whose peer is IPv4-mapped (a dual-stack socket
///   talking IPv4) gets `family = AF_INET`; `remote_ip` is always the
///   IPv4-mapped form for IPv4 (FR-1.1).
/// * FR-1.5: an EGRESS key has `local_port = 0`; an INGRESS key has
///   `remote_port = 0` and the local service port in `local_port`.
/// * A socket whose cgroup cannot be read is keyed under cgroup 0, the node
///   scope, rather than dropped.
///
/// Returns `None` for a family other than `AF_INET`/`AF_INET6` or when a
/// peer field cannot be read.
#[inline(always)]
pub fn flow_key_from_sk(sk: *const u8, dir: u8) -> Option<FlowKey> {
    let Ok(family) = read_u16(sk, cfg_loc!(sk_family)) else {
        return None;
    };
    let mut key = FlowKey {
        cgroup_id: owner_cgroup(sk).unwrap_or(0),
        remote_ip: [0; 16],
        remote_port: 0,
        local_port: 0,
        protocol: 0,
        direction: dir,
        family: 0,
        _pad: 0,
    };
    if family == AF_INET {
        let Ok(daddr) = read_u32(sk, cfg_loc!(sk_daddr)) else {
            return None;
        };
        // sk_daddr is in network order, so its memory bytes are the address.
        key.remote_ip = v4_mapped(daddr.to_ne_bytes());
        key.family = AF_INET as u8;
    } else if family == AF_INET6 {
        if read_into(sk, cfg_loc!(sk_v6_daddr), &mut key.remote_ip).is_err() {
            return None;
        }
        key.family = v6_key_family(&key.remote_ip) as u8;
    } else {
        return None;
    }
    let Some(protocol) = sk_protocol(sk) else {
        return None;
    };
    key.protocol = protocol as u8;
    // Only the port the direction keeps is read.
    let ingress = dir == DIRECTION_INGRESS;
    let port = if ingress {
        let Ok(num) = read_u16(sk, cfg_loc!(sk_num)) else {
            return None;
        };
        num // host order
    } else {
        let Ok(dport) = read_u16(sk, cfg_loc!(sk_dport)) else {
            return None;
        };
        u16::from_be(dport)
    };
    (key.remote_port, key.local_port) = key_ports(ingress, port);
    Some(key)
}

/// FR-1.2 rule 2, for UDP sockets and TCP sockets first seen mid-life:
/// INGRESS iff the local port was explicitly bound (`SOCK_BINDPORT_LOCK`) or
/// the socket was cloned from a listening parent (`sk_max_ack_backlog > 0`,
/// because Linux `sk_clone_lock` strips `SOCK_BINDPORT_LOCK` on accepted TCP
/// children while preserving `sk_max_ack_backlog`, whereas active clients
/// never call `listen()` and always have `sk_max_ack_backlog == 0`).
#[inline(always)]
pub fn direction_for_unobserved(sk: *const u8) -> u8 {
    // read_bits handles both forms of sk_userlocks: a bitfield, or a u8.
    if let Ok(locks) = read_bits(sk, cfg_loc!(sk_userlocks)) {
        if locks & SOCK_BINDPORT_LOCK != 0 {
            return DIRECTION_INGRESS;
        }
    }
    if let Ok(backlog) = read_u32(sk, cfg_loc!(sk_max_ack_backlog)) {
        if backlog > 0 {
            return DIRECTION_INGRESS;
        }
    }
    DIRECTION_EGRESS
}

/// This CPU's metrics for `key` in the active epoch map (`FLOW_EPOCH[0]`),
/// inserting a zero entry first if there is none.
#[inline(always)]
pub fn flow_metrics_mut(key: &FlowKey) -> Option<&'static mut FlowMetrics> {
    let epoch = FLOW_EPOCH.get(0).copied().unwrap_or(0);
    let ptr = if epoch == 1 {
        get_or_insert(&FLOW_STATS_1, key)?
    } else {
        get_or_insert(&FLOW_STATS_0, key)?
    };
    // SAFETY: a per-CPU value of a map that lives as long as the program;
    // nothing else on this CPU touches it while the program runs.
    Some(unsafe { &mut *ptr })
}

/// This CPU's value for `key` in `map`. Only a miss inserts (`BPF_NOEXIST`,
/// zero value) and looks up again: an LRU update pops a free node before it
/// checks for the key, so inserting on every call would take the LRU locks
/// per segment and, on a full map, could evict another live flow just to fail
/// with `EEXIST`.
#[inline(always)]
fn get_or_insert(
    map: &LruPerCpuHashMap<FlowKey, FlowMetrics, FLOW_STATS_ENTRIES>,
    key: &FlowKey,
) -> Option<*mut FlowMetrics> {
    if let Some(ptr) = map.get_ptr_mut(key) {
        return Some(ptr);
    }
    // EEXIST from a concurrent insert on another CPU is fine.
    let _ = map.insert(key, &ZERO_METRICS, u64::from(BPF_NOEXIST));
    map.get_ptr_mut(key)
}

/// This CPU's `RECEPTOR_TELEMETRY` counters.
#[inline(always)]
fn telemetry() -> Option<&'static mut ReceptorCounters> {
    let ptr = RECEPTOR_TELEMETRY.get_ptr_mut(0)?;
    // SAFETY: as in `flow_metrics_mut`.
    Some(unsafe { &mut *ptr })
}

/// Increments `RECEPTOR_TELEMETRY.skb_events_filtered` for a benign
/// `kfree_skb` drop reason discarded by `DROP_REASON_FILTER` (FR-2.3).
#[inline(always)]
pub fn inc_skb_events_filtered() {
    if let Some(c) = telemetry() {
        c.skb_events_filtered = c.skb_events_filtered.wrapping_add(1);
    }
}

/// The source IP and source L4 port of a received TCP or UDP `sk_buff` (both
/// carry the 2-byte big-endian source port at offset 0 of the transport
/// header). An IPv4 packet on an `AF_INET6` socket keys as `AF_INET`.
#[inline(always)]
pub fn skb_source(skb: *const u8) -> Option<Peer> {
    let Ok(head) = read_ptr(skb, cfg_loc!(skb_head)) else {
        return None;
    };
    let Ok(nh) = read_u16(skb, cfg_loc!(skb_network_header)) else {
        return None;
    };
    let Ok(th) = read_u16(skb, cfg_loc!(skb_transport_header)) else {
        return None;
    };
    if nh == HEADER_UNSET || th == HEADER_UNSET {
        return None;
    }
    let mut sport = [0u8; 2];
    if read_into(head.wrapping_add(usize::from(th)), L4_SOURCE, &mut sport).is_err() {
        return None;
    }
    let mut ip = [0u8; IP_PREFIX];
    if read_into(head.wrapping_add(usize::from(nh)), IP_HEADER, &mut ip).is_err() {
        return None;
    }
    ip_udp_source(&ip, sport)
}

/// Pushes `ev` onto `PRECURSOR_EVENTS` after applying the per-CPU token bucket
/// (FR-2.5). A rate-limited event increments `precursor_ratelimited` and skips
/// `PRECURSOR_EVENTS.reserve`; a full ring buffer counts `ringbuf_dropped`.
#[inline(always)]
pub fn emit_event(ev: &PrecursorEvent) {
    if let Some(ptr) = PRECURSOR_RATELIMIT.get_ptr_mut(0) {
        // SAFETY: per-CPU array slot 0 belongs exclusively to this CPU for the
        // duration of this BPF program invocation.
        let rl = unsafe { &mut *ptr };
        let (rate_per_sec, burst) = cfg_ratelimit();
        let (allowed, next_refill, next_tokens) = ratelimit_allow(
            rl.last_refill_ns,
            rl.tokens,
            ev.ktime_ns,
            rate_per_sec,
            burst,
        );
        rl.last_refill_ns = next_refill;
        rl.tokens = next_tokens;
        if !allowed {
            if let Some(c) = telemetry() {
                c.precursor_ratelimited = c.precursor_ratelimited.wrapping_add(1);
            }
            return;
        }
    }
    match PRECURSOR_EVENTS.reserve(0) {
        Some(mut entry) => {
            entry.write(*ev);
            entry.submit(0);
        }
        None => {
            if let Some(c) = telemetry() {
                c.ringbuf_dropped = c.ringbuf_dropped.wrapping_add(1);
            }
        }
    }
}

/// The `SOCK_CTX` entry of `sk`. With `create`, a missing entry is created
/// all zero (so without `DIRECTION_SET`), and a failure to create it counts
/// `sock_ctx_misses`. `sk` must be the hook's own socket argument: the helper
/// takes only a pointer the verifier knows to be a socket.
#[inline(always)]
pub fn sock_ctx(sk: *const u8, create: bool) -> Option<&'static mut SockCtx> {
    let flags = if create {
        u64::from(BPF_SK_STORAGE_GET_F_CREATE)
    } else {
        0
    };
    // SAFETY: the helper checks its arguments; a null result is handled.
    let ctx = unsafe {
        bpf_sk_storage_get(
            ptr::from_ref(&SOCK_CTX).cast_mut().cast(),
            sk.cast_mut().cast(),
            ptr::null_mut(),
            flags,
        )
    }
    .cast::<SockCtx>();
    if ctx.is_null() {
        if create {
            if let Some(c) = telemetry() {
                c.sock_ctx_misses = c.sock_ctx_misses.wrapping_add(1);
            }
        }
        return None;
    }
    // SAFETY: non-null storage owned by `sk`, alive while the socket is.
    Some(unsafe { &mut *ctx })
}

/// Deletes the `SOCK_CTX` entry of `sk`. A failure is harmless: the kernel
/// frees the storage with the socket.
#[inline(always)]
pub fn sock_ctx_delete(sk: *const u8) {
    // SAFETY: as in `sock_ctx`.
    unsafe {
        bpf_sk_storage_delete(
            ptr::from_ref(&SOCK_CTX).cast_mut().cast(),
            sk.cast_mut().cast(),
        );
    }
}
