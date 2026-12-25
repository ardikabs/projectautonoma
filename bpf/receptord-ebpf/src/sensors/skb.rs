//! Actionable kernel packet-drop sensor (docs/SRS.md §7, FR-2.3).
//!
//! Attached to `tp_btf/kfree_skb` only on kernels whose tracepoint carries a
//! `reason` argument (Linux >= 5.17, probed from BTF by userspace). Benign
//! reasons absent from `DROP_REASON_FILTER` are discarded in-kernel and
//! counted in `RECEPTOR_TELEMETRY.skb_events_filtered` without consuming
//! rate-limit tokens.

use core::ptr;

use aya_ebpf::{
    helpers::bpf_ktime_get_ns, macros::btf_tracepoint, programs::BtfTracePointContext,
};
use receptord_logic::{
    fallback_l4_offset, parse_skb_tuple, skb_egress_from_sk_num, v4_mapped, v6_key_family,
    IPPROTO_TCP, IPPROTO_UDP, IP_HDR_BYTES,
};

use super::common::{
    direction_for_unobserved, emit_event, fixed, inc_skb_events_filtered, owner_cgroup,
    sk_protocol, AF_INET, AF_INET6, HEADER_UNSET,
};
use crate::{
    abi::{PrecursorEvent, DIRECTION_EGRESS, DIRECTION_UNSPECIFIED, SIGNAL_SKB_DROP},
    kread::{read_into, read_ptr, read_u16, read_u32, read_u8},
    layout::FieldLoc,
    maps::{cfg_loc, DROP_REASON_FILTER},
};

/// First 40 bytes of the IP header (full IPv6 header or IPv4 header).
const IP_HDR: FieldLoc = fixed(0, IP_HDR_BYTES as u8);
/// TCP/UDP `[sport, dport]` (first 4 bytes of the transport header).
const L4_PORTS: FieldLoc = fixed(0, 4);

// Non-fullsock TCP states (`include/net/tcp_states.h`): `sk_fullsock(sk)` is
// false for `inet_timewait_sock` (6) and `request_sock` (12), which do not
// carry `struct sock` fields beyond `struct sock_common`.
const TCP_TIME_WAIT: u8 = 6;
const TCP_NEW_SYN_RECV: u8 = 12;

// L3 EtherTypes (`include/uapi/linux/if_ether.h`).
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;

/// Populates `ev`'s endpoint fields from a connected INET fullsock `sk` when
/// `sk_dport != 0`. Returns `true` if `sk` supplied a complete tuple.
#[inline(always)]
fn fill_from_connected_sk(sk: *const u8, family: u16, ev: &mut PrecursorEvent) -> bool {
    let Ok(dport) = read_u16(sk, cfg_loc!(sk_dport)) else {
        return false;
    };
    if dport == 0 {
        return false;
    }
    if family == AF_INET {
        let Ok(daddr) = read_u32(sk, cfg_loc!(sk_daddr)) else {
            return false;
        };
        ev.remote_ip = v4_mapped(daddr.to_ne_bytes());
        ev.family = AF_INET as u8;
    } else if family == AF_INET6 {
        if read_into(sk, cfg_loc!(sk_v6_daddr), &mut ev.remote_ip).is_err() {
            return false;
        }
        ev.family = v6_key_family(&ev.remote_ip) as u8;
    } else {
        return false;
    }
    ev.remote_port = u16::from_be(dport);
    ev.local_port = read_u16(sk, cfg_loc!(sk_num)).unwrap_or(0);
    ev.protocol = sk_protocol(sk).unwrap_or(0) as u8;
    true
}

/// Best-effort L3/L4 tuple extraction from `skb` headers for IPv4/IPv6 skbs.
/// When `sk_num != 0` (an unconnected INET fullsock), compares `sk_num` against
/// L4 `(sport, dport)` to distinguish TX from RX before falling back to
/// `default_egress`.
#[inline(always)]
fn fill_from_skb(skb: *const u8, sk_num: u16, default_egress: bool, ev: &mut PrecursorEvent) {
    let Ok(proto) = read_u16(skb, cfg_loc!(skb_protocol)) else {
        return;
    };
    let eth_proto = u16::from_be(proto);
    if eth_proto != ETH_P_IP && eth_proto != ETH_P_IPV6 {
        return;
    }
    let Ok(head) = read_ptr(skb, cfg_loc!(skb_head)) else {
        return;
    };
    let Ok(nh) = read_u16(skb, cfg_loc!(skb_network_header)) else {
        return;
    };
    if nh == HEADER_UNSET {
        return;
    }
    let ip_ptr = head.wrapping_add(usize::from(nh));
    let mut ip = [0u8; IP_HDR_BYTES];
    if read_into(ip_ptr, IP_HDR, &mut ip).is_err() {
        return;
    }
    let version = ip[0] >> 4;
    let l4_proto = if version == 4 {
        ip[9]
    } else if version == 6 {
        ip[6]
    } else {
        return;
    };
    let mut ports = [0u8; 4];
    let mut egress = default_egress;
    if l4_proto == IPPROTO_TCP || l4_proto == IPPROTO_UDP {
        let th = read_u16(skb, cfg_loc!(skb_transport_header)).unwrap_or(HEADER_UNSET);
        let l4_ptr = if th != HEADER_UNSET && th > nh {
            Some(head.wrapping_add(usize::from(th)))
        } else {
            fallback_l4_offset(ip[0]).map(|off| ip_ptr.wrapping_add(off))
        };
        if let Some(p) = l4_ptr {
            if read_into(p, L4_PORTS, &mut ports).is_ok() {
                egress = skb_egress_from_sk_num(sk_num, ports, default_egress);
            }
        }
    }
    if let Some(tuple) = parse_skb_tuple(&ip, ports, egress) {
        ev.remote_ip = tuple.remote_ip;
        ev.remote_port = tuple.remote_port;
        ev.local_port = tuple.local_port;
        ev.protocol = tuple.protocol;
        ev.family = tuple.family;
    }
}

/// Actionable `kfree_skb(skb, location, reason)` drops (FR-2.3).
#[btf_tracepoint(function = "kfree_skb")]
pub fn skb_drop(ctx: BtfTracePointContext) -> u32 {
    let reason: u32 = ctx.arg(2);
    // SAFETY: `DROP_REASON_FILTER` is populated before attach and never mutated
    // while `skb_drop` is attached; reading a `u8` entry is safe.
    if unsafe { DROP_REASON_FILTER.get(&reason) }.is_none() {
        inc_skb_events_filtered();
        return 0;
    }

    let skb: *const u8 = ctx.arg(0);
    let sk = read_ptr(skb, cfg_loc!(skb_sk)).unwrap_or(ptr::null());

    let mut ev = PrecursorEvent {
        // SAFETY: the helper has no preconditions.
        ktime_ns: unsafe { bpf_ktime_get_ns() },
        cgroup_id: 0,
        remote_ip: [0; 16],
        remote_port: 0,
        local_port: 0,
        reason_code: reason,
        protocol: 0,
        direction: DIRECTION_UNSPECIFIED,
        signal_kind: SIGNAL_SKB_DROP,
        family: 0,
        _pad: 0,
    };

    // Guard against non-fullsock `inet_timewait_sock` (TCP_TIME_WAIT) and
    // `request_sock` (TCP_NEW_SYN_RECV), which only share `struct sock_common`.
    let is_fullsock = !sk.is_null()
        && matches!(
            read_u8(sk, cfg_loc!(sk_state)),
            Ok(state) if state != TCP_TIME_WAIT && state != TCP_NEW_SYN_RECV
        );

    let mut filled = false;
    let mut sk_num: u16 = 0;
    if is_fullsock {
        ev.cgroup_id = owner_cgroup(sk).unwrap_or(0);
        if let Ok(family) = read_u16(sk, cfg_loc!(sk_family)) {
            if family == AF_INET || family == AF_INET6 {
                ev.direction = direction_for_unobserved(sk);
                filled = fill_from_connected_sk(sk, family, &mut ev);
                if !filled {
                    sk_num = read_u16(sk, cfg_loc!(sk_num)).unwrap_or(0);
                }
            }
        }
    }
    if !filled {
        fill_from_skb(skb, sk_num, ev.direction == DIRECTION_EGRESS, &mut ev);
    }

    emit_event(&ev);
    0
}
