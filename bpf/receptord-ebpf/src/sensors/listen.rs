//! Listen-queue overflow precursor sensors (docs/SRS.md §7, FR-1.1, FR-2.2).
//!
//! `tcp_conn_req` (`fentry/tcp_conn_request`) observes incoming SYNs on a
//! listening socket and detects accept-queue overflow (`reason_code = 1`) and
//! SYN-queue capacity (`reason_code = 2`).
//!
//! `tcp_v4_syn_recv` (`fexit/tcp_v4_syn_recv_sock`) and `tcp_v6_syn_recv`
//! (`fexit/tcp_v6_syn_recv_sock`) detect completed handshakes dropped because
//! the accept queue is full (`ret == NULL` with `sk_ack_backlog >
//! sk_max_ack_backlog`). Per FR-1.1, `tcp_v6_syn_recv` skips IPv4 `skb`s,
//! which the kernel delegates to `tcp_v4_syn_recv_sock`.

use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::{fentry, fexit},
    programs::{FEntryContext, FExitContext},
};
use receptord_logic::{listen_overflow_reason, Peer, IPPROTO_TCP};

use super::common::{emit_event, owner_cgroup, skb_source, AF_INET};
use crate::{
    abi::{
        PrecursorEvent, DIRECTION_INGRESS, LISTEN_OVERFLOW_ACCEPT_QUEUE, SIGNAL_LISTEN_OVERFLOW,
    },
    kread::{read_u16, read_u32},
    maps::cfg_loc,
};

/// Emits `SIGNAL_LISTEN_OVERFLOW` (`DIRECTION_INGRESS`) for listener `sk`,
/// using peer address/port from `peer` (extracted from `skb`) when available.
#[inline(always)]
fn emit_listen_overflow(sk: *const u8, peer: Option<Peer>, reason_code: u32) {
    let (remote_ip, remote_port, family) = match peer {
        Some(p) => (p.ip, p.port, p.family),
        None => (
            [0; 16],
            0,
            read_u16(sk, cfg_loc!(sk_family)).unwrap_or(0) as u8,
        ),
    };
    let ev = PrecursorEvent {
        // SAFETY: the helper has no preconditions.
        ktime_ns: unsafe { bpf_ktime_get_ns() },
        cgroup_id: owner_cgroup(sk).unwrap_or(0),
        remote_ip,
        remote_port,
        local_port: read_u16(sk, cfg_loc!(sk_num)).unwrap_or(0),
        reason_code,
        protocol: IPPROTO_TCP,
        direction: DIRECTION_INGRESS,
        signal_kind: SIGNAL_LISTEN_OVERFLOW,
        family,
        _pad: 0,
    };
    emit_event(&ev);
}

/// Incoming SYN on a listening socket:
/// `tcp_conn_request(rsk_ops, af_ops, sk, skb)`.
#[fentry(function = "tcp_conn_request")]
pub fn tcp_conn_req(ctx: FEntryContext) -> u32 {
    let sk: *const u8 = ctx.arg(2);
    let skb: *const u8 = ctx.arg(3);
    let Ok(ack_backlog) = read_u32(sk, cfg_loc!(sk_ack_backlog)) else {
        return 0;
    };
    let Ok(max_ack_backlog) = read_u32(sk, cfg_loc!(sk_max_ack_backlog)) else {
        return 0;
    };
    let qlen = read_u32(sk, cfg_loc!(icsk_accept_qlen)).map_or(-1i32, |v| v as i32);
    let Some(reason) = listen_overflow_reason(ack_backlog, max_ack_backlog, qlen) else {
        return 0;
    };
    let peer = skb_source(skb);
    emit_listen_overflow(sk, peer, reason);
    0
}

/// Shared body for `tcp_v4_syn_recv_sock` and `tcp_v6_syn_recv_sock`:
/// `(sk, skb, req, dst, req_unhash, own_req) -> struct sock *`.
#[inline(always)]
fn on_syn_recv_exit(ctx: &FExitContext, skip_v4: bool) -> u32 {
    let ret: *const u8 = ctx.arg(6);
    if !ret.is_null() {
        return 0;
    }
    let sk: *const u8 = ctx.arg(0);
    let skb: *const u8 = ctx.arg(1);
    let Ok(ack_backlog) = read_u32(sk, cfg_loc!(sk_ack_backlog)) else {
        return 0;
    };
    let Ok(max_ack_backlog) = read_u32(sk, cfg_loc!(sk_max_ack_backlog)) else {
        return 0;
    };
    if ack_backlog <= max_ack_backlog {
        return 0;
    }
    let peer = skb_source(skb);
    if skip_v4 {
        if let Some(p) = peer {
            if p.family == AF_INET as u8 {
                return 0;
            }
        }
    }
    emit_listen_overflow(sk, peer, LISTEN_OVERFLOW_ACCEPT_QUEUE);
    0
}

/// Completed IPv4 handshake dropped on accept-queue overflow (also handles
/// IPv4-mapped clients on dual-stack IPv6 listeners).
#[fexit(function = "tcp_v4_syn_recv_sock")]
pub fn tcp_v4_syn_recv(ctx: FExitContext) -> u32 {
    on_syn_recv_exit(&ctx, false)
}

/// Completed native IPv6 handshake dropped on accept-queue overflow.
#[fexit(function = "tcp_v6_syn_recv_sock")]
pub fn tcp_v6_syn_recv(ctx: FExitContext) -> u32 {
    on_syn_recv_exit(&ctx, true)
}
