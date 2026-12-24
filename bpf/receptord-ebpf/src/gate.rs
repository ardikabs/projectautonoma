//! Phase-0 gate probes (feature `gate`, docs/SRS.md §5.4 step 2).
//!
//! One program per attach type receptord uses. Each reads kernel struct
//! fields through the locations userspace injects into `RECEPTOR_CONFIG`
//! (see `kread.rs`) and records what it read in its `GATE_OBS` slot. The
//! privileged test in `internal/gate` drives sockets with known properties
//! and compares. A program records only sockets whose remote port equals
//! `GATE_TARGET[0]`; 0 means no target.
//!
//! `gate_set_state` also writes the maps a sensor writes (`FLOW_STATS_0`,
//! `SOCK_CTX`, `PRECURSOR_EVENTS`, and `RECEPTOR_TELEMETRY` on failure), so
//! the test can check each map's plumbing from kernel to userspace.

use core::{mem, ptr};

use aya_ebpf::{
    bindings::BPF_SK_STORAGE_GET_F_CREATE,
    btf_maps::Array,
    helpers::{bpf_ktime_get_ns, bpf_probe_read_kernel, generated::bpf_sk_storage_get},
    macros::{btf_map, btf_tracepoint, fentry, fexit},
    programs::{BtfTracePointContext, FEntryContext, FExitContext},
};

use crate::{
    abi::{
        FlowKey, FlowMetrics, PrecursorEvent, ReceptorCounters, SockCtx, DIRECTION_EGRESS,
        SIGNAL_CONNECT_FAILURE,
    },
    kread::{read_bits, read_bytes16, read_ptr, read_u16, read_u32, read_u64},
    layout::{GateObservation, KernelLayout},
    maps::{FLOW_STATS_0, PRECURSOR_EVENTS, RECEPTOR_CONFIG, RECEPTOR_TELEMETRY, SOCK_CTX},
};

/// `GATE_OBS` slots, one per program.
const SLOT_SET_STATE: u32 = 0;
const SLOT_TCP_SENDMSG: u32 = 1;
const SLOT_UDP_SENDMSG: u32 = 2;

const TCP_ESTABLISHED: i32 = 1;
const TCP_SYN_SENT: i32 = 2;
const AF_INET: u16 = 2;
const IPPROTO_TCP: u8 = 6;

/// What each program last recorded, indexed by the `SLOT_*` constants.
#[btf_map]
pub static GATE_OBS: Array<GateObservation, 3> = Array::new();

/// The remote port the programs match, set by userspace (host order).
#[btf_map]
pub static GATE_TARGET: Array<u32, 1> = Array::new();

/// The first 8 bytes of the UAPI `struct sockaddr_in`. Its layout is fixed by
/// the user ABI, so it needs no injected location.
#[repr(C)]
#[derive(Copy, Clone)]
struct SockaddrIn {
    family: u16,
    port: u16, // network order
    addr: u32, // network order
}

/// Returns the target port, or `None` when userspace has not set one.
#[inline(always)]
fn target_port() -> Option<u16> {
    let port = *GATE_TARGET.get(0)?;
    if port == 0 || port > u32::from(u16::MAX) {
        return None;
    }
    Some(port as u16)
}

/// Returns `sk`'s remote port in host order.
#[inline(always)]
fn sock_dport(sk: *const u8, l: &KernelLayout) -> Option<u16> {
    match read_u16(sk, &l.sk_dport) {
        Ok(port) => Some(u16::from_be(port)),
        Err(_) => None,
    }
}

/// The socket owner's cgroup id, `sk->sk_cgrp_data.cgroup->kn->id`; 0 when
/// any hop fails. Each hop is read against its own root type (NFR-5: never
/// `bpf_get_current_cgroup_id()`).
#[inline(always)]
fn sock_cgroup_id(sk: *const u8, l: &KernelLayout) -> u64 {
    let Ok(cgroup) = read_ptr(sk, &l.sk_cgroup) else {
        return 0;
    };
    let Ok(kn) = read_ptr(cgroup, &l.cgroup_kn) else {
        return 0;
    };
    read_u64(kn, &l.kn_id).unwrap_or(0)
}

/// Clears `slot` for a new observation and counts the hit. Fields a program
/// fails to read stay 0, so a failed read never shows an older value.
#[inline(always)]
fn begin_observation(slot: u32) -> Option<&'static mut GateObservation> {
    let ptr = GATE_OBS.get_ptr_mut(slot)?;
    // SAFETY: an array map value pointer is valid and aligned for the map's
    // value type for the life of the program.
    let obs = unsafe { &mut *ptr };
    let hits = obs.hits.saturating_add(1);
    // SAFETY: GateObservation is plain integers; all-zero is a valid value.
    *obs = unsafe { mem::zeroed() };
    obs.hits = hits;
    Some(obs)
}

/// `::ffff:a.b.c.d` for an IPv4 address in network order.
#[inline(always)]
fn v4_mapped(addr: u32) -> [u8; 16] {
    let a = addr.to_ne_bytes();
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a[0], a[1], a[2], a[3]]
}

/// This CPU's `RECEPTOR_TELEMETRY` counters.
#[inline(always)]
fn telemetry() -> Option<&'static mut ReceptorCounters> {
    let ptr = RECEPTOR_TELEMETRY.get_ptr_mut(0)?;
    // SAFETY: a per-CPU array value pointer is this CPU's copy, valid for
    // the life of the program.
    Some(unsafe { &mut *ptr })
}

/// Client connections to the target: SYN_SENT -> ESTABLISHED.
#[btf_tracepoint(function = "inet_sock_set_state")]
pub fn gate_set_state(ctx: BtfTracePointContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let oldstate: i32 = ctx.arg(1);
    let newstate: i32 = ctx.arg(2);
    if oldstate != TCP_SYN_SENT || newstate != TCP_ESTABLISHED {
        return 0;
    }
    let Some(target) = target_port() else {
        return 0;
    };
    let l = RECEPTOR_CONFIG.load().layout;
    let Some(dport) = sock_dport(sk, &l) else {
        return 0;
    };
    if dport != target {
        return 0;
    }
    let Some(obs) = begin_observation(SLOT_SET_STATE) else {
        return 0;
    };
    obs.cgroup_id = sock_cgroup_id(sk, &l);
    obs.family = read_u16(sk, &l.sk_family).unwrap_or(0);
    obs.num = read_u16(sk, &l.sk_num).unwrap_or(0);
    obs.dport = dport;
    obs.daddr4 = read_u32(sk, &l.sk_daddr).unwrap_or(0);
    if let Ok(daddr6) = read_bytes16(sk, &l.sk_v6_daddr) {
        obs.daddr6 = daddr6;
    }
    // read_bits takes both forms sk_userlocks can have: a bitfield (on all
    // five measured kernels, 5.15 through 6.8) and a plain u8.
    obs.userlocks = read_bits(sk, &l.sk_userlocks).unwrap_or(0);

    let key = FlowKey {
        cgroup_id: obs.cgroup_id,
        remote_ip: v4_mapped(obs.daddr4),
        remote_port: dport,
        local_port: 0,
        protocol: IPPROTO_TCP,
        direction: DIRECTION_EGRESS,
        family: obs.family as u8,
        _pad: 0,
    };
    record_plumbing(sk, &key, obs.num);
    0
}

/// Writes one entry for this connection to `FLOW_STATS_0`, `SOCK_CTX` and
/// `PRECURSOR_EVENTS`.
#[inline(always)]
fn record_plumbing(sk: *const u8, key: &FlowKey, local_port: u16) {
    let metrics = FlowMetrics {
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
        connect_successes: 1,
        connect_failures: 0,
        active_closes: 0,
    };
    // An LRU map evicts rather than fails when full; an error here is not
    // something the gate needs to count.
    let _ = FLOW_STATS_0.insert(key, &metrics, 0);

    // aya's SkStorage accessors take a sock_addr context, so call the helper
    // directly.
    // SAFETY: the map pointer is the map definition the loader relocates;
    // `sk` is the hook's BTF-typed `struct sock *`.
    let sock_ctx = unsafe {
        bpf_sk_storage_get(
            ptr::from_ref(&SOCK_CTX).cast_mut().cast(),
            sk.cast_mut().cast(),
            ptr::null_mut(),
            u64::from(BPF_SK_STORAGE_GET_F_CREATE),
        )
    }
    .cast::<SockCtx>();
    if sock_ctx.is_null() {
        if let Some(c) = telemetry() {
            c.sock_ctx_misses = c.sock_ctx_misses.wrapping_add(1);
        }
    } else {
        // SAFETY: a non-null sk storage pointer is this socket's value.
        unsafe { (*sock_ctx).key = *key };
    }

    match PRECURSOR_EVENTS.reserve(0) {
        Some(mut entry) => {
            entry.write(PrecursorEvent {
                // SAFETY: the helper takes no arguments.
                ktime_ns: unsafe { bpf_ktime_get_ns() },
                cgroup_id: key.cgroup_id,
                remote_ip: key.remote_ip,
                remote_port: key.remote_port,
                local_port,
                reason_code: 0,
                protocol: key.protocol,
                direction: key.direction,
                // Any kind would do: the gate checks delivery, not meaning.
                signal_kind: SIGNAL_CONNECT_FAILURE,
                family: key.family,
                _pad: 0,
            });
            entry.submit(0);
        }
        None => {
            if let Some(c) = telemetry() {
                c.ringbuf_dropped = c.ringbuf_dropped.wrapping_add(1);
            }
        }
    }
}

/// TCP sends to the target: the `tcp_sock` counters after the send.
#[fexit(function = "tcp_sendmsg")]
pub fn gate_tcp_sendmsg(ctx: FExitContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let Some(target) = target_port() else {
        return 0;
    };
    let l = RECEPTOR_CONFIG.load().layout;
    let Some(dport) = sock_dport(sk, &l) else {
        return 0;
    };
    if dport != target {
        return 0;
    }
    let Some(obs) = begin_observation(SLOT_TCP_SENDMSG) else {
        return 0;
    };
    obs.cgroup_id = sock_cgroup_id(sk, &l);
    obs.family = read_u16(sk, &l.sk_family).unwrap_or(0);
    obs.num = read_u16(sk, &l.sk_num).unwrap_or(0);
    obs.dport = dport;
    // `struct tcp_sock` begins with `struct sock` (through
    // inet_connection_sock and inet_sock), so `sk` is also its base.
    obs.srtt_us = read_u32(sk, &l.tp_srtt_us).map_or(0, |srtt| srtt >> 3);
    obs.bytes_acked = read_u64(sk, &l.tp_bytes_acked).unwrap_or(0);
    obs.segs_out = read_u32(sk, &l.tp_segs_out).unwrap_or(0);
    obs.snd_wnd = read_u32(sk, &l.tp_snd_wnd).unwrap_or(0);
    obs.rcv_wnd = read_u32(sk, &l.tp_rcv_wnd).unwrap_or(0);
    0
}

/// UDP sends addressed to the target: `msg->msg_name` as a `sockaddr_in`.
#[fentry(function = "udp_sendmsg")]
pub fn gate_udp_sendmsg(ctx: FEntryContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let msg: *const u8 = ctx.arg(1);
    let Some(target) = target_port() else {
        return 0;
    };
    let l = RECEPTOR_CONFIG.load().layout;
    let Ok(name) = read_ptr(msg, &l.msg_name) else {
        return 0;
    };
    // A connected socket sends with no address: msg_name is null and the
    // read fails.
    // SAFETY: the helper validates the address; see kread.rs.
    let Ok(sin) = (unsafe { bpf_probe_read_kernel(name.cast::<SockaddrIn>()) }) else {
        return 0;
    };
    let dport = u16::from_be(sin.port);
    if sin.family != AF_INET || dport != target {
        return 0;
    }
    let Some(obs) = begin_observation(SLOT_UDP_SENDMSG) else {
        return 0;
    };
    obs.cgroup_id = sock_cgroup_id(sk, &l);
    obs.family = sin.family;
    obs.dport = dport;
    obs.daddr4 = sin.addr;
    0
}
