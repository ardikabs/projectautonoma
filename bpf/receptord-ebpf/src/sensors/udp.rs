//! UDP endpoint sensors (docs/SRS.md §7, FR-1.1, FR-1.2 rule 2, FR-1.4).
//!
//! `udp_sendmsg` and `udp_v6_sendmsg` (on the kernel's `udpv6_sendmsg`) count
//! datagrams sent, `udp_recv` (`skb_consume_udp`) datagrams delivered to the
//! application. A socket's direction is decided at its first datagram and
//! kept in `SOCK_CTX`; the remote fields of the key are filled per datagram,
//! since one unconnected socket talks to many peers. A reply received on an
//! EGRESS socket counts as `rx_*` of the EGRESS flow.
//!
//! These are fentry programs, the optional `udp_` group: the loader drops it
//! on kernels that cannot attach fentry (arm64 below 6.4).

use aya_ebpf::{macros::fentry, programs::FEntryContext};
use receptord_logic::{
    keyed_remote_port, v4_name, v6_name, v6_read, Peer, V6Name, V6Read, SOCKADDR_IN6_BYTES,
    SOCKADDR_IN_BYTES, SOCKADDR_IN_LEN, SOCKADDR_MIN_LEN,
};

use super::common::{
    direction_for_unobserved, flow_key_from_sk, flow_metrics_mut, sk_protocol, skb_source,
    sock_ctx, AF_INET, AF_INET6, SOCKADDR_FAMILY, SOCKADDR_IN, SOCKADDR_IN6,
};
use crate::{
    abi::{FlowKey, DIRECTION_INGRESS, DIRECTION_SET},
    kread::{read_into, read_ptr, read_u16, read_u32},
    maps::cfg_loc,
};

const IPPROTO_UDP: u16 = 17;

/// The key template of a UDP socket `sk`: cgroup, protocol, direction and,
/// for INGRESS, the local port. Rule 2 decides the direction at the first
/// datagram and `SOCK_CTX` keeps it. Without a `SOCK_CTX` (its creation
/// failed and was counted) the template is rebuilt per datagram.
#[inline(always)]
fn template(sk: *const u8) -> Option<FlowKey> {
    if sk_protocol(sk) != Some(IPPROTO_UDP) {
        return None;
    }
    let Some(ctx) = sock_ctx(sk, true) else {
        return flow_key_from_sk(sk, direction_for_unobserved(sk));
    };
    if ctx.flags & DIRECTION_SET == 0 {
        // The peer fields read here are replaced per datagram.
        ctx.key = flow_key_from_sk(sk, direction_for_unobserved(sk))?;
        ctx.flags = DIRECTION_SET;
    }
    Some(ctx.key)
}

/// Counts one datagram of `len` bytes from or to `peer` on the flow of
/// `key`. FR-1.5: only an EGRESS key carries the remote port.
#[inline(always)]
fn count(mut key: FlowKey, peer: &Peer, tx: bool, len: u64) {
    key.remote_ip = peer.ip;
    key.family = peer.family;
    key.remote_port = keyed_remote_port(key.direction == DIRECTION_INGRESS, peer.port);
    let Some(m) = flow_metrics_mut(&key) else {
        return;
    };
    if tx {
        m.tx_bytes = m.tx_bytes.wrapping_add(len);
        m.tx_packets = m.tx_packets.wrapping_add(1);
    } else {
        m.rx_bytes = m.rx_bytes.wrapping_add(len);
        m.rx_packets = m.rx_packets.wrapping_add(1);
    }
}

/// The connected peer of `sk`; `None` if it has no remote port (an
/// unconnected socket, whose send the kernel rejects).
#[inline(always)]
fn sk_peer(sk: *const u8) -> Option<Peer> {
    let Ok(family) = read_u16(sk, cfg_loc!(sk_family)) else {
        return None;
    };
    let Ok(dport) = read_u16(sk, cfg_loc!(sk_dport)) else {
        return None;
    };
    if dport == 0 {
        return None;
    }
    if family == AF_INET {
        let Ok(daddr) = read_u32(sk, cfg_loc!(sk_daddr)) else {
            return None;
        };
        // Network order, so the memory bytes are the address.
        return Some(Peer::v4(daddr.to_ne_bytes(), u16::from_be(dport)));
    }
    if family == AF_INET6 {
        let mut daddr6 = [0u8; 16];
        if read_into(sk, cfg_loc!(sk_v6_daddr), &mut daddr6).is_err() {
            return None;
        }
        return Some(Peer::v6(daddr6, u16::from_be(dport)));
    }
    None
}

/// `msg->msg_name` and `msg->msg_namelen`. The name is the kernel copy of
/// the `sendto`/`sendmsg` address; null for a send without one.
#[inline(always)]
fn msg_name(msg: *const u8) -> Option<(*const u8, i32)> {
    let Ok(name) = read_ptr(msg, cfg_loc!(msg_name)) else {
        return None;
    };
    let Ok(namelen) = read_u32(msg, cfg_loc!(msg_namelen)) else {
        return None;
    };
    Some((name, namelen as i32))
}

/// The destination of a `udp_sendmsg` datagram, as the kernel picks it: the
/// address if one was given, else the connected peer. `None` where the
/// kernel rejects the send (short address, wrong family, port 0).
///
/// `msg_name` is read exactly as far as `msg_namelen` covers: the 16 bytes of
/// a `sockaddr_in`, and only for a length of at least 16, which the kernel
/// requires too. A read past the end of a shorter address could fail on an
/// unmapped page and the datagram would go uncounted. No 2-byte family read
/// comes first: `udp_sendmsg` takes only `AF_INET` (and `AF_UNSPEC`), and
/// those 16 bytes hold the family.
#[inline(always)]
fn v4_destination(sk: *const u8, msg: *const u8) -> Option<Peer> {
    let (name, namelen) = msg_name(msg)?;
    if name.is_null() {
        return sk_peer(sk);
    }
    if namelen < SOCKADDR_IN_LEN {
        return None;
    }
    let mut addr = [0u8; SOCKADDR_IN_BYTES];
    if read_into(name, SOCKADDR_IN, &mut addr).is_err() {
        return None;
    }
    v4_name(&addr, namelen)
}

/// The destination of a `udpv6_sendmsg` datagram that `udpv6_sendmsg` sends
/// itself. `None` for one it hands to `udp_sendmsg` (an `AF_INET` address or
/// an IPv4-mapped destination, counted there: FR-1.1 de-duplication) and for
/// one the kernel rejects.
///
/// `msg_name` is read exactly as far as `msg_namelen` covers: the 2-byte
/// family first (length at least 2), then the 24 bytes of a `sockaddr_in6`
/// for `AF_INET6` (length at least 24, `SIN6_LEN_RFC2133`). An `AF_INET`
/// address is not read further, `udp_sendmsg` counts it.
#[inline(always)]
fn v6_destination(sk: *const u8, msg: *const u8) -> Option<Peer> {
    let (name, namelen) = msg_name(msg)?;
    let peer = if name.is_null() {
        sk_peer(sk)?
    } else {
        if namelen < SOCKADDR_MIN_LEN {
            return None;
        }
        let Ok(family) = read_u16(name, SOCKADDR_FAMILY) else {
            return None;
        };
        match v6_read(family, namelen) {
            V6Read::Skip => return None,
            V6Read::Connected => sk_peer(sk)?,
            V6Read::Address => {
                let mut addr = [0u8; SOCKADDR_IN6_BYTES];
                if read_into(name, SOCKADDR_IN6, &mut addr).is_err() {
                    return None;
                }
                match v6_name(&addr, namelen)? {
                    V6Name::Peer(peer) => peer,
                    V6Name::Connected => sk_peer(sk)?,
                }
            }
        }
    };
    if peer.family != AF_INET6 as u8 {
        return None;
    }
    Some(peer)
}

/// IPv4 sends, including those `udpv6_sendmsg` delegates for IPv4-mapped
/// destinations.
#[fentry(function = "udp_sendmsg")]
pub fn udp_sendmsg(ctx: FEntryContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let msg: *const u8 = ctx.arg(1);
    let len: u64 = ctx.arg(2);
    let Some(key) = template(sk) else {
        return 0;
    };
    if let Some(peer) = v4_destination(sk, msg) {
        count(key, &peer, true, len);
    }
    0
}

/// IPv6 sends with a native IPv6 destination. The program is `udp_v6_sendmsg`
/// so it shares the `udp_` prefix of the optional group; it attaches to the
/// kernel's `udpv6_sendmsg`.
#[fentry(function = "udpv6_sendmsg")]
pub fn udp_v6_sendmsg(ctx: FEntryContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let msg: *const u8 = ctx.arg(1);
    let len: u64 = ctx.arg(2);
    // The destination first, so a send handed to udp_sendmsg (and counted
    // there) costs no SOCK_CTX lookup here.
    let Some(peer) = v6_destination(sk, msg) else {
        return 0;
    };
    if let Some(key) = template(sk) {
        count(key, &peer, true, len);
    }
    0
}

/// A datagram delivered to the application by `udp_recvmsg` or
/// `udpv6_recvmsg`: `skb_consume_udp(sk, skb, len)`. A negative `len` is a
/// `MSG_PEEK`; that datagram is counted when it is really read.
#[fentry(function = "skb_consume_udp")]
pub fn udp_recv(ctx: FEntryContext) -> u32 {
    let sk: *const u8 = ctx.arg(0);
    let skb: *const u8 = ctx.arg(1);
    let len: i32 = ctx.arg(2);
    if len < 0 {
        return 0;
    }
    let Some(key) = template(sk) else {
        return 0;
    };
    if let Some(peer) = skb_source(skb) {
        count(key, &peer, false, len as u64);
    }
    0
}
