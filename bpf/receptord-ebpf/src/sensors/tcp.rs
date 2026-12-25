//! TCP lifecycle, direction, volume, RTT, retransmits, zero-window and
//! synchronous connect-error sensors (docs/SRS.md §7, FR-1.2, FR-1.3, FR-1.4,
//! FR-2.1, FR-2.2, FR-2.4).
//!
//! `tcp_set_state` follows the socket state machine: it decides the direction
//! of sockets seen from establishment, counts connect attempts, successes,
//! failures and active closes, and flushes the counters at the final
//! `-> TCP_CLOSE`. `tcp_probe` adds the `tcp_sock` counter deltas, the RTT
//! sample and zero-window edge detection on every received segment, adopting
//! sockets first seen mid-life (FR-1.2 rule 2). `tcp_retransmit` counts
//! retransmitted segments. `tcp_v4_conn_in`/`tcp_v4_connect`,
//! `tcp_v6_conn_in`/`tcp_v6_connect` and `tcp_sendmsg` (on
//! `tcp_sendmsg_locked`) are optional trampoline sensors for synchronous
//! connect errors and send-path counter snapshots.

use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::{btf_tracepoint, fentry, fexit},
    programs::{BtfTracePointContext, FEntryContext, FExitContext},
};
use receptord_logic::{
    add_delta_u32, add_delta_u64, rtt_bounds, tcp_v4_uaddr, v6_name, v6_read, zw_edge, Peer,
    V6Name, V6Read, SOCKADDR_IN6_BYTES, SOCKADDR_IN_BYTES, SOCKADDR_IN_LEN, SOCKADDR_MIN_LEN,
};

use super::common::{
    direction_for_unobserved, emit_event, flow_key_from_sk, flow_metrics_mut, owner_cgroup,
    sk_protocol, sock_ctx, sock_ctx_delete, AF_INET, AF_INET6, SOCKADDR_FAMILY, SOCKADDR_IN,
    SOCKADDR_IN6,
};
use crate::{
    abi::{
        FlowKey, FlowMetrics, PrecursorEvent, SockCtx, ATTEMPT_RECORDED, DIRECTION_EGRESS,
        DIRECTION_INGRESS, DIRECTION_SET, IN_CONNECT, SIGNAL_CONNECT_FAILURE,
        SIGNAL_ZERO_WIN_LOCAL, SIGNAL_ZERO_WIN_REMOTE, ZW_LOCAL_ACTIVE, ZW_REMOTE_ACTIVE,
    },
    kread::{read_into, read_u16, read_u32, read_u64, read_u8},
    maps::cfg_loc,
};

// Kernel `TCP_*` socket states (include/net/tcp_states.h, stable UAPI values).
const TCP_ESTABLISHED: i32 = 1;
const TCP_SYN_SENT: i32 = 2;
const TCP_SYN_RECV: i32 = 3;
const TCP_FIN_WAIT1: i32 = 4;
const TCP_CLOSE: i32 = 7;
const TCP_LISTEN: i32 = 10;

const IPPROTO_TCP: u16 = 6;

/// Whether `sk` is an IPv4 or IPv6 TCP socket. `inet_sock_set_state` also
/// fires for other protocols.
#[inline(always)]
fn is_inet_tcp(sk: *const u8) -> bool {
    if sk_protocol(sk) != Some(IPPROTO_TCP) {
        return false;
    }
    match read_u16(sk, cfg_loc!(sk_family)) {
        Ok(family) => family == AF_INET || family == AF_INET6,
        Err(_) => false,
    }
}

/// Sets the `tcp_sock` counter snapshots of `ctx` to the current values, so
/// counting starts from now.
#[inline(always)]
fn snapshot(sk: *const u8, ctx: &mut SockCtx) {
    if let Ok(v) = read_u64(sk, cfg_loc!(tp_bytes_acked)) {
        ctx.last_bytes_acked = v;
    }
    if let Ok(v) = read_u64(sk, cfg_loc!(tp_bytes_received)) {
        ctx.last_bytes_received = v;
    }
    if let Ok(v) = read_u32(sk, cfg_loc!(tp_segs_out)) {
        ctx.last_segs_out = v;
    }
    if let Ok(v) = read_u32(sk, cfg_loc!(tp_segs_in)) {
        ctx.last_segs_in = v;
    }
}

/// Adds the counter growth since the snapshots to `m` and advances the
/// snapshots monotonically (FR-1.4).
#[inline(always)]
fn advance(sk: *const u8, ctx: &mut SockCtx, m: &mut FlowMetrics) {
    if let Ok(v) = read_u64(sk, cfg_loc!(tp_bytes_acked)) {
        (m.tx_bytes, ctx.last_bytes_acked) = add_delta_u64(m.tx_bytes, ctx.last_bytes_acked, v);
    }
    if let Ok(v) = read_u64(sk, cfg_loc!(tp_bytes_received)) {
        (m.rx_bytes, ctx.last_bytes_received) =
            add_delta_u64(m.rx_bytes, ctx.last_bytes_received, v);
    }
    if let Ok(v) = read_u32(sk, cfg_loc!(tp_segs_out)) {
        (m.tx_packets, ctx.last_segs_out) = add_delta_u32(m.tx_packets, ctx.last_segs_out, v);
    }
    if let Ok(v) = read_u32(sk, cfg_loc!(tp_segs_in)) {
        (m.rx_packets, ctx.last_segs_in) = add_delta_u32(m.rx_packets, ctx.last_segs_in, v);
    }
}

/// (Re)starts `ctx` for `key`: the direction is decided, counting starts now.
/// Preserves `IN_CONNECT` if `fentry/tcp_v{4,6}_connect` already set it.
#[inline(always)]
fn start_ctx(sk: *const u8, ctx: &mut SockCtx, key: &FlowKey, flags: u32) {
    ctx.key = *key;
    snapshot(sk, ctx);
    ctx.flags = (ctx.flags & IN_CONNECT) | DIRECTION_SET | flags;
}

/// The `SOCK_CTX` entry of `sk`, created and started in direction `dir()` if
/// the socket has none yet.
#[inline(always)]
fn ctx_or_start(sk: *const u8, dir: impl FnOnce() -> u8) -> Option<&'static mut SockCtx> {
    let ctx = sock_ctx(sk, true)?;
    if ctx.flags & DIRECTION_SET == 0 {
        let key = flow_key_from_sk(sk, dir())?;
        start_ctx(sk, ctx, &key, 0);
    }
    Some(ctx)
}

/// Adds one RTT sample (`srtt_us >> 3`, already shifted) to `m`.
#[inline(always)]
fn add_rtt(m: &mut FlowMetrics, srtt: u32) {
    (m.srtt_min_us, m.srtt_max_us) = rtt_bounds(m.srtt_samples, m.srtt_min_us, m.srtt_max_us, srtt);
    m.srtt_sum_us = m.srtt_sum_us.wrapping_add(u64::from(srtt));
    m.srtt_samples = m.srtt_samples.wrapping_add(1);
}

/// Socket state changes of TCP sockets.
#[btf_tracepoint(function = "inet_sock_set_state")]
pub fn tcp_set_state(ctx: BtfTracePointContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let oldstate: i32 = ctx.arg(1);
    let newstate: i32 = ctx.arg(2);
    let relevant = newstate == TCP_CLOSE
        || (oldstate == TCP_CLOSE && newstate == TCP_SYN_SENT)
        || newstate == TCP_ESTABLISHED
        || (oldstate == TCP_ESTABLISHED && newstate == TCP_FIN_WAIT1);
    if !relevant {
        return 0;
    }
    if !is_inet_tcp(sk) {
        return 0;
    }
    if newstate == TCP_CLOSE {
        on_close(sk, oldstate == TCP_SYN_SENT);
    } else if newstate == TCP_SYN_SENT {
        on_connect(sk);
    } else if newstate == TCP_FIN_WAIT1 {
        if let Some(ctx) = ctx_or_start(sk, || direction_for_unobserved(sk)) {
            if let Some(m) = flow_metrics_mut(&ctx.key) {
                m.active_closes = m.active_closes.wrapping_add(1);
            }
        }
    } else if oldstate == TCP_SYN_SENT {
        // Rule 1: a client socket. One that was already in SYN_SENT at load
        // has no SOCK_CTX yet and is started here.
        if let Some(ctx) = ctx_or_start(sk, || DIRECTION_EGRESS) {
            if let Some(m) = flow_metrics_mut(&ctx.key) {
                m.connect_successes = m.connect_successes.wrapping_add(1);
            }
        }
    } else if oldstate == TCP_SYN_RECV {
        // Rule 1: an accepted child socket.
        on_accepted(sk);
    }
    0
}

/// `CLOSE -> SYN_SENT`: a `connect()` attempt. The socket gets an EGRESS
/// `SOCK_CTX`, replacing any older one.
#[inline(always)]
fn on_connect(sk: *const u8) {
    let Some(key) = flow_key_from_sk(sk, DIRECTION_EGRESS) else {
        return;
    };
    if let Some(ctx) = sock_ctx(sk, true) {
        start_ctx(sk, ctx, &key, ATTEMPT_RECORDED);
    }
    if let Some(m) = flow_metrics_mut(&key) {
        m.connect_attempts = m.connect_attempts.wrapping_add(1);
    }
}

/// `SYN_RECV -> ESTABLISHED`: the socket gets an INGRESS `SOCK_CTX`.
#[inline(always)]
fn on_accepted(sk: *const u8) {
    let Some(key) = flow_key_from_sk(sk, DIRECTION_INGRESS) else {
        return;
    };
    if let Some(ctx) = sock_ctx(sk, true) {
        start_ctx(sk, ctx, &key, 0);
    }
}

/// `-> CLOSE`: the final counter flush, then the `SOCK_CTX` is deleted. From
/// `SYN_SENT` it is also a connect failure (FR-1.3, FR-2.4), unless
/// `IN_CONNECT` is set (synchronous failure inside `tcp_v{4,6}_connect`,
/// which `fexit` will record once with the real `-ret` errno).
#[inline(always)]
fn on_close(sk: *const u8, connect_failed: bool) {
    match sock_ctx(sk, false) {
        Some(ctx) if ctx.flags & DIRECTION_SET != 0 => {
            if connect_failed && ctx.flags & IN_CONNECT != 0 {
                return;
            }
            if let Some(m) = flow_metrics_mut(&ctx.key) {
                advance(sk, ctx, m);
                if connect_failed {
                    m.connect_failures = m.connect_failures.wrapping_add(1);
                }
            }
            if connect_failed {
                emit_connect_failure(sk, &ctx.key);
            }
            sock_ctx_delete(sk);
        }
        _ => {
            if !connect_failed {
                return;
            }
            // No SOCK_CTX (it could not be created at SYN_SENT): count the
            // failure on the key read from the socket.
            let Some(key) = flow_key_from_sk(sk, DIRECTION_EGRESS) else {
                return;
            };
            if let Some(m) = flow_metrics_mut(&key) {
                m.connect_failures = m.connect_failures.wrapping_add(1);
            }
            emit_connect_failure(sk, &key);
        }
    }
}

/// Emits `SIGNAL_CONNECT_FAILURE` for `sk` with `reason_code = sk_err` and
/// the actual ports (no FR-1.5 zeroing), as far as the kernel still has them.
/// `sk_err` is 0 when the application closed the socket before the handshake
/// completed.
#[inline(always)]
fn emit_connect_failure(sk: *const u8, key: &FlowKey) {
    let mut ev = PrecursorEvent {
        // SAFETY: the helper has no preconditions.
        ktime_ns: unsafe { bpf_ktime_get_ns() },
        cgroup_id: key.cgroup_id,
        remote_ip: key.remote_ip,
        remote_port: 0,
        local_port: 0,
        reason_code: 0,
        protocol: key.protocol,
        direction: DIRECTION_EGRESS,
        signal_kind: SIGNAL_CONNECT_FAILURE,
        family: key.family,
        _pad: 0,
    };
    if let Ok(dport) = read_u16(sk, cfg_loc!(sk_dport)) {
        ev.remote_port = u16::from_be(dport);
    }
    // 0 for a client without an explicit bind: tcp_set_state(TCP_CLOSE)
    // runs inet_put_port(), which zeroes inet_num (sk_num), before the
    // tracepoint fires. inet_sock.inet_sport would still hold the port, but
    // KernelLayout does not carry it.
    if let Ok(num) = read_u16(sk, cfg_loc!(sk_num)) {
        ev.local_port = num;
    }
    if let Ok(err) = read_u32(sk, cfg_loc!(sk_err)) {
        ev.reason_code = err;
    }
    emit_event(&ev);
}

/// Emits a zero-window precursor event with actual socket ports (no FR-1.5
/// zeroing) and the socket's flow direction (FR-2.2).
#[inline(always)]
fn emit_zero_window(sk: *const u8, key: &FlowKey, kind: u8) {
    let mut ev = PrecursorEvent {
        // SAFETY: the helper has no preconditions.
        ktime_ns: unsafe { bpf_ktime_get_ns() },
        cgroup_id: key.cgroup_id,
        remote_ip: key.remote_ip,
        remote_port: 0,
        local_port: 0,
        reason_code: 0,
        protocol: key.protocol,
        direction: key.direction,
        signal_kind: kind,
        family: key.family,
        _pad: 0,
    };
    if let Ok(dport) = read_u16(sk, cfg_loc!(sk_dport)) {
        ev.remote_port = u16::from_be(dport);
    }
    if let Ok(num) = read_u16(sk, cfg_loc!(sk_num)) {
        ev.local_port = num;
    }
    emit_event(&ev);
}

/// Every segment a TCP socket receives in ESTABLISHED: counter deltas, RTT
/// sample and edge-triggered zero-window detection (FR-1.4, FR-2.1, FR-2.2).
/// A socket first seen here gets its `SOCK_CTX` now, with direction by rule 2
/// and snapshots at the current counters, so its history is not counted.
#[btf_tracepoint(function = "tcp_probe")]
pub fn tcp_probe(ctx: BtfTracePointContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    if !is_inet_tcp(sk) {
        return 0;
    }
    let Some(sc) = ctx_or_start(sk, || direction_for_unobserved(sk)) else {
        return 0;
    };
    let Some(m) = flow_metrics_mut(&sc.key) else {
        return 0;
    };
    advance(sk, sc, m);
    if let Ok(srtt_us) = read_u32(sk, cfg_loc!(tp_srtt_us)) {
        let srtt = srtt_us >> 3;
        if srtt != 0 {
            add_rtt(m, srtt);
        }
    }
    if let Ok(rcv_wnd) = read_u32(sk, cfg_loc!(tp_rcv_wnd)) {
        let (next_flags, emit) = zw_edge(sc.flags, ZW_LOCAL_ACTIVE, rcv_wnd);
        sc.flags = next_flags;
        if emit {
            emit_zero_window(sk, &sc.key, SIGNAL_ZERO_WIN_LOCAL);
        }
    }
    if let Ok(snd_wnd) = read_u32(sk, cfg_loc!(tp_snd_wnd)) {
        let (next_flags, emit) = zw_edge(sc.flags, ZW_REMOTE_ACTIVE, snd_wnd);
        sc.flags = next_flags;
        if emit {
            emit_zero_window(sk, &sc.key, SIGNAL_ZERO_WIN_REMOTE);
        }
    }
    0
}

/// Retransmitted TCP segments (FR-2.1).
#[btf_tracepoint(function = "tcp_retransmit_skb")]
pub fn tcp_retransmit(ctx: BtfTracePointContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    if !is_inet_tcp(sk) {
        return 0;
    }
    let Some(sc) = ctx_or_start(sk, || direction_for_unobserved(sk)) else {
        return 0;
    };
    if let Some(m) = flow_metrics_mut(&sc.key) {
        m.retransmits = m.retransmits.wrapping_add(1);
    }
    0
}

/// Marks `sk` as inside `tcp_v{4,6}_connect` without setting `DIRECTION_SET`,
/// so `on_connect` still initializes `SOCK_CTX` and `on_close` defers
/// synchronous connect failures to `fexit`.
#[inline(always)]
fn on_connect_enter(sk: *const u8) -> u32 {
    if let Some(sc) = sock_ctx(sk, true) {
        sc.flags |= IN_CONNECT;
    }
    0
}

/// Clears `IN_CONNECT` on `SOCK_CTX`; if `DIRECTION_SET` is unset (the entry
/// was created solely to carry `IN_CONNECT`), deletes it.
#[inline(always)]
fn clear_in_connect(sk: *const u8) {
    if let Some(sc) = sock_ctx(sk, false) {
        sc.flags &= !IN_CONNECT;
        if sc.flags & DIRECTION_SET == 0 {
            sock_ctx_delete(sk);
        }
    }
}

/// Entry hook for `tcp_v4_connect`: sets `IN_CONNECT` on `SOCK_CTX`.
#[fentry(function = "tcp_v4_connect")]
pub fn tcp_v4_conn_in(ctx: FEntryContext) -> u32 {
    on_connect_enter(ctx.arg(0))
}

/// Entry hook for `tcp_v6_connect`: sets `IN_CONNECT` on `SOCK_CTX`.
#[fentry(function = "tcp_v6_connect")]
pub fn tcp_v6_conn_in(ctx: FEntryContext) -> u32 {
    on_connect_enter(ctx.arg(0))
}

/// Records a synchronous `connect()` failure on `sk` to `peer` with negative
/// kernel errno `ret` (FR-1.3, FR-2.4).
#[inline(always)]
fn record_sync_connect_failure(sk: *const u8, peer: &Peer, ret: i32) {
    let mut attempt_recorded = false;
    if let Some(sc) = sock_ctx(sk, false) {
        attempt_recorded = sc.flags & ATTEMPT_RECORDED != 0;
        sc.flags &= !IN_CONNECT;
        sock_ctx_delete(sk);
    }
    let cgroup_id = owner_cgroup(sk).unwrap_or(0);
    let key = FlowKey {
        cgroup_id,
        remote_ip: peer.ip,
        remote_port: peer.port,
        local_port: 0,
        protocol: IPPROTO_TCP as u8,
        direction: DIRECTION_EGRESS,
        family: peer.family,
        _pad: 0,
    };
    if let Some(m) = flow_metrics_mut(&key) {
        if !attempt_recorded {
            m.connect_attempts = m.connect_attempts.wrapping_add(1);
        }
        m.connect_failures = m.connect_failures.wrapping_add(1);
    }
    let ev = PrecursorEvent {
        // SAFETY: the helper has no preconditions.
        ktime_ns: unsafe { bpf_ktime_get_ns() },
        cgroup_id,
        remote_ip: peer.ip,
        remote_port: peer.port,
        local_port: read_u16(sk, cfg_loc!(sk_num)).unwrap_or(0),
        reason_code: ret.unsigned_abs(),
        protocol: IPPROTO_TCP as u8,
        direction: DIRECTION_EGRESS,
        signal_kind: SIGNAL_CONNECT_FAILURE,
        family: peer.family,
        _pad: 0,
    };
    emit_event(&ev);
}

/// Synchronous IPv4 `connect()` failures (FR-1.3, FR-2.4). Also handles
/// IPv4-mapped destinations delegated from `tcp_v6_connect` (FR-1.1).
#[fexit(function = "tcp_v4_connect")]
pub fn tcp_v4_connect(ctx: FExitContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let ret: i32 = ctx.arg(3);
    if ret >= 0 {
        clear_in_connect(sk);
        return 0;
    }
    let uaddr: *const u8 = ctx.arg(1);
    let addr_len: i32 = ctx.arg(2);
    if uaddr.is_null() || addr_len < SOCKADDR_IN_LEN {
        clear_in_connect(sk);
        return 0;
    }
    let mut addr = [0u8; SOCKADDR_IN_BYTES];
    if read_into(uaddr, SOCKADDR_IN, &mut addr).is_err() {
        clear_in_connect(sk);
        return 0;
    }
    let Some(peer) = tcp_v4_uaddr(&addr, addr_len) else {
        clear_in_connect(sk);
        return 0;
    };
    record_sync_connect_failure(sk, &peer, ret);
    0
}

/// Synchronous native IPv6 `connect()` failures (FR-1.3, FR-2.4). Skips
/// IPv4-mapped destinations, which `tcp_v6_connect` delegates to
/// `tcp_v4_connect` (FR-1.1 de-duplication).
#[fexit(function = "tcp_v6_connect")]
pub fn tcp_v6_connect(ctx: FExitContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let ret: i32 = ctx.arg(3);
    if ret >= 0 {
        clear_in_connect(sk);
        return 0;
    }
    let uaddr: *const u8 = ctx.arg(1);
    let addr_len: i32 = ctx.arg(2);
    if uaddr.is_null() || addr_len < SOCKADDR_MIN_LEN {
        clear_in_connect(sk);
        return 0;
    }
    let Ok(family) = read_u16(uaddr, SOCKADDR_FAMILY) else {
        clear_in_connect(sk);
        return 0;
    };
    if v6_read(family, addr_len) != V6Read::Address {
        clear_in_connect(sk);
        return 0;
    }
    let mut addr = [0u8; SOCKADDR_IN6_BYTES];
    if read_into(uaddr, SOCKADDR_IN6, &mut addr).is_err() {
        clear_in_connect(sk);
        return 0;
    }
    let Some(V6Name::Peer(peer)) = v6_name(&addr, addr_len) else {
        clear_in_connect(sk);
        return 0;
    };
    if peer.family != AF_INET6 as u8 {
        clear_in_connect(sk);
        return 0;
    }
    record_sync_connect_failure(sk, &peer, ret);
    0
}

/// Send-path TCP counter snapshot advance (FR-1.4). Attached to
/// `tcp_sendmsg_locked` (where the socket lock is held) to serialize against
/// `tcp_probe`, while keeping the ELF program name `tcp_sendmsg`.
#[fexit(function = "tcp_sendmsg_locked")]
pub fn tcp_sendmsg(ctx: FExitContext) -> u32 {
    let ret: i32 = ctx.arg(3);
    if ret <= 0 {
        return 0;
    }
    let sk: *const u8 = ctx.arg(0);
    if !is_inet_tcp(sk) {
        return 0;
    }
    let Ok(state) = read_u8(sk, cfg_loc!(sk_state)) else {
        return 0;
    };
    if i32::from(state) == TCP_CLOSE || i32::from(state) == TCP_LISTEN {
        return 0;
    }
    let Some(sc) = ctx_or_start(sk, || direction_for_unobserved(sk)) else {
        return 0;
    };
    if let Some(m) = flow_metrics_mut(&sc.key) {
        advance(sk, sc, m);
    }
    0
}
