//! The pure logic of the receptord sensors (bpf/receptord-ebpf): counter
//! deltas, RTT bounds, address forms, the FR-1.5 port rule and the parsing of
//! socket addresses and packet headers once their bytes are on the stack.
//! A socket address is read in as few bytes as its family and length allow
//! (`v6_read`, `SOCKADDR_IN_BYTES`, `SOCKADDR_IN6_BYTES`), never past the
//! `msg_namelen` the kernel was given.
//!
//! Nothing here touches kernel memory, maps or helpers, so `make test` runs
//! these functions as ordinary host unit tests. The BPF crate reads the bytes
//! with `kread` and calls in here. Every function is `#[inline(always)]` and
//! indexes only fixed-size arrays at constant positions, so no panic path
//! reaches the verifier.

#![cfg_attr(not(test), no_std)]

/// Address families (`include/linux/socket.h`).
pub const AF_UNSPEC: u16 = 0;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// `sizeof(struct sockaddr_in)`.
pub const SOCKADDR_IN_LEN: i32 = 16;
/// `offsetof(struct sockaddr, sa_data)`: shorter addresses are rejected by
/// `udpv6_sendmsg`.
pub const SOCKADDR_MIN_LEN: i32 = 2;
/// `SIN6_LEN_RFC2133`, the shortest `sockaddr_in6` the kernel accepts.
pub const SOCKADDR_IN6_LEN: i32 = 24;
/// The bytes of a `sockaddr_in` [`v4_name`] reads: all of it.
pub const SOCKADDR_IN_BYTES: usize = SOCKADDR_IN_LEN as usize;
/// The bytes of a `sockaddr_in6` [`v6_name`] reads: through the end of
/// `sin6_addr`, which is `SIN6_LEN_RFC2133`. The kernel's own 28 also have
/// `sin6_scope_id`, which nothing here needs.
pub const SOCKADDR_IN6_BYTES: usize = SOCKADDR_IN6_LEN as usize;
/// The bytes of an IP header [`ip_udp_source`] reads: through the end of the
/// IPv6 source address (an IPv4 header is at least 20 bytes and is followed
/// by the 8-byte UDP header, so 24 bytes are always there).
pub const IP_PREFIX: usize = 24;
/// Full fixed IPv6 header length (also covers the 20-byte IPv4 header
/// including both source and destination addresses).
pub const IP_HDR_BYTES: usize = 40;

/// IP protocol numbers (UAPI `IPPROTO_*`).
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Default per-CPU precursor rate limit parameters (docs/SRS.md FR-2.5).
pub const DEFAULT_RATELIMIT_RATE_PER_SEC: u32 = 2_000;
pub const DEFAULT_RATELIMIT_BURST: u32 = 256;
/// Sentinel value for `ratelimit_rate_per_sec` that disables rate limiting.
pub const RATELIMIT_DISABLED: u32 = u32::MAX;

/// Listen-overflow `reason_code` values (docs/SRS.md FR-2.2).
pub const LISTEN_OVERFLOW_ACCEPT_QUEUE: u32 = 1;
pub const LISTEN_OVERFLOW_SYN_QUEUE: u32 = 2;

/// Strictly monotonic counter delta for `u64` kernel counters (`bytes_acked`,
/// `bytes_received`). Returns `(next_total, next_last)`, advancing only when
/// `now > last` so a stale backward read from a concurrent hook is ignored.
#[inline(always)]
pub fn add_delta_u64(total: u64, last: u64, now: u64) -> (u64, u64) {
    if now > last {
        (total.wrapping_add(now - last), now)
    } else {
        (total, last)
    }
}

/// Strictly monotonic counter delta for `u32` kernel counters (`segs_out`,
/// `segs_in`). Returns `(next_total, next_last)`, advancing only when `now` is
/// ahead of `last` in signed 32-bit modular arithmetic
/// (`(now.wrapping_sub(last) as i32) > 0`), so legitimate `u32` wraparound
/// advances while a stale backward read is ignored.
#[inline(always)]
pub fn add_delta_u32(total: u64, last: u32, now: u32) -> (u64, u32) {
    let d = now.wrapping_sub(last);
    if (d as i32) > 0 {
        (total.wrapping_add(u64::from(d)), now)
    } else {
        (total, last)
    }
}

/// The RTT `(min, max)` after the sample `srtt`, given `samples` taken
/// before it. The first sample seeds both bounds: until then the stored ones
/// are meaningless.
#[inline(always)]
pub fn rtt_bounds(samples: u32, min: u32, max: u32, srtt: u32) -> (u32, u32) {
    if samples == 0 {
        return (srtt, srtt);
    }
    (
        if srtt < min { srtt } else { min },
        if srtt > max { srtt } else { max },
    )
}

/// `::ffff:a.b.c.d` for the IPv4 address `addr` (network order bytes).
#[inline(always)]
pub fn v4_mapped(addr: [u8; 4]) -> [u8; 16] {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, addr[0], addr[1], addr[2], addr[3],
    ]
}

/// Whether `ip` is an IPv4-mapped IPv6 address (`::ffff:0:0/96`).
#[inline(always)]
pub fn is_v4_mapped(ip: &[u8; 16]) -> bool {
    let mut zero = 0u8;
    let mut i = 0;
    while i < 10 {
        zero |= ip[i];
        i += 1;
    }
    zero == 0 && ip[10] == 0xff && ip[11] == 0xff
}

/// The key family of the IPv6 address `ip`: `AF_INET` for an IPv4-mapped
/// one (FR-1.1), else `AF_INET6`.
#[inline(always)]
pub fn v6_key_family(ip: &[u8; 16]) -> u16 {
    if is_v4_mapped(ip) {
        AF_INET
    } else {
        AF_INET6
    }
}

/// A datagram's peer: its address (IPv4 in mapped form), host-order port and
/// the key family.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Peer {
    pub ip: [u8; 16],
    pub port: u16,
    pub family: u8,
}

impl Peer {
    /// An IPv4 peer; `port` in host order.
    #[inline(always)]
    pub fn v4(addr: [u8; 4], port: u16) -> Peer {
        Peer {
            ip: v4_mapped(addr),
            port,
            family: AF_INET as u8,
        }
    }

    /// An IPv6 peer; an IPv4-mapped address keys as `AF_INET` (FR-1.1).
    #[inline(always)]
    pub fn v6(ip: [u8; 16], port: u16) -> Peer {
        Peer {
            ip,
            port,
            family: v6_key_family(&ip) as u8,
        }
    }
}

/// FR-1.5: `(remote_port, local_port)` of a key from the one port its
/// direction keeps. An EGRESS key keeps the remote port, an INGRESS key the
/// local (service) port; the other is 0.
#[inline(always)]
pub fn key_ports(ingress: bool, port: u16) -> (u16, u16) {
    if ingress {
        (0, port)
    } else {
        (port, 0)
    }
}

/// FR-1.5: the `remote_port` of a key whose peer port is `port`.
#[inline(always)]
pub fn keyed_remote_port(ingress: bool, port: u16) -> u16 {
    key_ports(ingress, port).0
}

/// The destination of a `udp_sendmsg` datagram sent to the address `name`
/// of length `namelen`: the 16 bytes of a `sockaddr_in`, read only when
/// `namelen` covers them. `None` where the kernel rejects the send: shorter
/// than a `sockaddr_in`, a family other than `AF_INET` (or `AF_UNSPEC`, which
/// `udp_sendmsg` takes as `AF_INET`), or port 0.
#[inline(always)]
pub fn v4_name(name: &[u8; SOCKADDR_IN_BYTES], namelen: i32) -> Option<Peer> {
    if namelen < SOCKADDR_IN_LEN {
        return None;
    }
    // `sa_family`: native order, as the kernel stores it.
    let family = u16::from_ne_bytes([name[0], name[1]]);
    if family != AF_INET && family != AF_UNSPEC {
        return None;
    }
    // `sin_port`, in host order.
    let port = u16::from_be_bytes([name[2], name[3]]);
    if port == 0 {
        return None;
    }
    Some(Peer::v4([name[4], name[5], name[6], name[7]], port))
}

/// What a `udpv6_sendmsg` address needs read, decided by [`v6_read`] from
/// its 2-byte family and its length alone, so that no more bytes are read
/// than `namelen` covers.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum V6Read {
    /// Nothing more: `AF_UNSPEC`, which `udpv6_sendmsg` drops, so the
    /// datagram goes to the socket's connected peer.
    Connected,
    /// The [`SOCKADDR_IN6_BYTES`] of a `sockaddr_in6`, for [`v6_name`]:
    /// `AF_INET6` and a length that covers them.
    Address,
    /// Nothing counted here: `AF_INET` (`udpv6_sendmsg` hands it to
    /// `udp_sendmsg`, which counts it), another family, an `AF_INET6`
    /// address shorter than `SIN6_LEN_RFC2133`, or one that does not even
    /// cover the family. The kernel rejects all of them but `AF_INET`.
    Skip,
}

/// How much of a `udpv6_sendmsg` address of family `family` and length
/// `namelen` to read next. `family` is the 2 bytes at the start of the
/// address, which may be read only when `namelen` covers them
/// ([`SOCKADDR_MIN_LEN`]).
#[inline(always)]
pub fn v6_read(family: u16, namelen: i32) -> V6Read {
    if namelen < SOCKADDR_MIN_LEN {
        return V6Read::Skip;
    }
    if family == AF_UNSPEC {
        return V6Read::Connected;
    }
    if family == AF_INET6 && namelen >= SOCKADDR_IN6_LEN {
        return V6Read::Address;
    }
    V6Read::Skip
}

/// Where a `udpv6_sendmsg` address sends the datagram.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum V6Name {
    /// To this peer (which may be IPv4-mapped).
    Peer(Peer),
    /// To the socket's connected peer: `udpv6_sendmsg` drops an `AF_UNSPEC`
    /// address.
    Connected,
}

/// The destination of a `udpv6_sendmsg` datagram sent to the address `name`
/// of length `namelen`, from the [`SOCKADDR_IN6_BYTES`] that [`v6_read`]
/// asked for. `None` for an `AF_INET` address (`udpv6_sendmsg` hands it to
/// `udp_sendmsg`) and where the kernel rejects the send: shorter than
/// `sa_data`, an `AF_INET6` address shorter than `SIN6_LEN_RFC2133`, another
/// family, or port 0.
#[inline(always)]
pub fn v6_name(name: &[u8; SOCKADDR_IN6_BYTES], namelen: i32) -> Option<V6Name> {
    // `sa_family`: native order, as the kernel stores it.
    match v6_read(u16::from_ne_bytes([name[0], name[1]]), namelen) {
        V6Read::Connected => return Some(V6Name::Connected),
        V6Read::Skip => return None,
        V6Read::Address => {}
    }
    // `sin6_port`, in host order.
    let port = u16::from_be_bytes([name[2], name[3]]);
    if port == 0 {
        return None;
    }
    let mut ip = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        ip[i] = name[8 + i];
        i += 1;
    }
    Some(V6Name::Peer(Peer::v6(ip, port)))
}

/// The source of a received datagram from the first [`IP_PREFIX`] bytes of
/// its IP header and the UDP `source` field (network order bytes). The
/// version nibble picks the header: IPv4 `saddr` at 12, IPv6 `saddr` at 8.
/// `None` for any other version.
#[inline(always)]
pub fn ip_udp_source(ip: &[u8; IP_PREFIX], udp_source: [u8; 2]) -> Option<Peer> {
    let port = u16::from_be_bytes(udp_source);
    let version = ip[0] >> 4;
    if version == 4 {
        return Some(Peer::v4([ip[12], ip[13], ip[14], ip[15]], port));
    }
    if version == 6 {
        let mut saddr = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            saddr[i] = ip[8 + i];
            i += 1;
        }
        return Some(Peer::v6(saddr, port));
    }
    None
}

/// Evaluates one event against a per-CPU token bucket (docs/SRS.md FR-2.5).
///
/// `cfg_rate` and `cfg_burst` are the configured rate (events/s/CPU) and burst;
/// `0` selects the SRS default (`2000` / `256`), and `cfg_rate == RATELIMIT_DISABLED`
/// allows every event without modifying state.
///
/// Returns `(allowed, next_last_refill_ns, next_tokens)`. Uses `ns_per_token`
/// division instead of `elapsed * rate` so arbitrarily long idle periods never
/// overflow `u64`, and advances `last_refill_ns` by `added * ns_per_token` when
/// not capped so sub-token remainders are preserved under sustained load.
#[inline(always)]
pub fn ratelimit_allow(
    last_refill_ns: u64,
    tokens: u32,
    now_ns: u64,
    cfg_rate: u32,
    cfg_burst: u32,
) -> (bool, u64, u32) {
    if cfg_rate == RATELIMIT_DISABLED {
        return (true, last_refill_ns, tokens);
    }
    let rate = if cfg_rate == 0 {
        DEFAULT_RATELIMIT_RATE_PER_SEC
    } else {
        cfg_rate
    };
    let burst = if cfg_burst == 0 {
        DEFAULT_RATELIMIT_BURST
    } else {
        cfg_burst
    };

    if last_refill_ns == 0 {
        return (true, now_ns, burst - 1);
    }

    let ns_per_token = 1_000_000_000u64 / u64::from(rate);
    if ns_per_token == 0 {
        return (true, now_ns, burst - 1);
    }

    let mut cur_tokens = tokens;
    let mut next_refill = last_refill_ns;
    let elapsed = now_ns.saturating_sub(last_refill_ns);
    let added = elapsed / ns_per_token;
    if added > 0 {
        if added >= u64::from(burst) || u64::from(cur_tokens).saturating_add(added) >= u64::from(burst) {
            cur_tokens = burst;
            next_refill = now_ns;
        } else {
            cur_tokens += added as u32;
            next_refill = last_refill_ns.wrapping_add(added.wrapping_mul(ns_per_token));
        }
    }

    if cur_tokens > 0 {
        (true, next_refill, cur_tokens - 1)
    } else {
        (false, next_refill, 0)
    }
}

/// Edge-triggered zero-window state transition (docs/SRS.md FR-2.2).
///
/// When `wnd == 0` and `bit` is unset in `flags`, sets `bit` and returns
/// `should_emit = true`. Repeated zero-window observations keep `bit` set and
/// suppress duplicates until `wnd > 0` re-arms (clears `bit`).
#[inline(always)]
pub fn zw_edge(flags: u32, bit: u32, wnd: u32) -> (u32, bool) {
    if wnd == 0 {
        if flags & bit == 0 {
            (flags | bit, true)
        } else {
            (flags, false)
        }
    } else {
        (flags & !bit, false)
    }
}

/// Parses the destination `struct sockaddr_in` of `tcp_v4_connect`. Unlike
/// `v4_name` (for UDP), TCP requires `sin_family == AF_INET`.
#[inline(always)]
pub fn tcp_v4_uaddr(name: &[u8; SOCKADDR_IN_BYTES], namelen: i32) -> Option<Peer> {
    if namelen < SOCKADDR_IN_LEN {
        return None;
    }
    let family = u16::from_ne_bytes([name[0], name[1]]);
    if family != AF_INET {
        return None;
    }
    let port = u16::from_be_bytes([name[2], name[3]]);
    if port == 0 {
        return None;
    }
    Some(Peer::v4([name[4], name[5], name[6], name[7]], port))
}

/// Classifies listen-queue pressure at `tcp_conn_request` (docs/SRS.md FR-2.2).
///
/// Mirrors the kernel's `sk_acceptq_is_full` (`ack_backlog > max_ack_backlog`)
/// and `inet_csk_reqsk_queue_is_full` (`qlen >= max_ack_backlog`). Accept-queue
/// overflow takes precedence over SYN-queue capacity.
#[inline(always)]
pub fn listen_overflow_reason(ack_backlog: u32, max_ack_backlog: u32, qlen: i32) -> Option<u32> {
    if ack_backlog > max_ack_backlog {
        return Some(LISTEN_OVERFLOW_ACCEPT_QUEUE);
    }
    if qlen >= 0 && (qlen as u32) >= max_ack_backlog {
        return Some(LISTEN_OVERFLOW_SYN_QUEUE);
    }
    None
}

/// Best-effort L3/L4 endpoint tuple extracted from a dropped `sk_buff`.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct SkbTuple {
    pub remote_ip: [u8; 16],
    pub remote_port: u16,
    pub local_port: u16,
    pub protocol: u8,
    pub family: u8,
}

/// Parses an IPv4 or IPv6 header (first 40 bytes) and optional 4-byte L4
/// `[sport, dport]` pair for `kfree_skb` (docs/SRS.md FR-2.3).
///
/// When `egress` is true, destination IP/port are reported as `remote_*` and
/// source port as `local_port`; otherwise source IP/port are `remote_*` and
/// destination port is `local_port`.
#[inline(always)]
pub fn parse_skb_tuple(ip: &[u8; IP_HDR_BYTES], l4_ports: [u8; 4], egress: bool) -> Option<SkbTuple> {
    let version = ip[0] >> 4;
    let (remote_ip, protocol, family) = if version == 4 {
        let ihl = ip[0] & 0x0f;
        if ihl < 5 {
            return None;
        }
        let addr4 = if egress {
            [ip[16], ip[17], ip[18], ip[19]]
        } else {
            [ip[12], ip[13], ip[14], ip[15]]
        };
        (v4_mapped(addr4), ip[9], AF_INET as u8)
    } else if version == 6 {
        let addr6 = if egress {
            [
                ip[24], ip[25], ip[26], ip[27], ip[28], ip[29], ip[30], ip[31], ip[32], ip[33],
                ip[34], ip[35], ip[36], ip[37], ip[38], ip[39],
            ]
        } else {
            [
                ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15], ip[16], ip[17],
                ip[18], ip[19], ip[20], ip[21], ip[22], ip[23],
            ]
        };
        (addr6, ip[6], v6_key_family(&addr6) as u8)
    } else {
        return None;
    };

    let (remote_port, local_port) = if protocol == IPPROTO_TCP || protocol == IPPROTO_UDP {
        let sport = u16::from_be_bytes([l4_ports[0], l4_ports[1]]);
        let dport = u16::from_be_bytes([l4_ports[2], l4_ports[3]]);
        if egress {
            (dport, sport)
        } else {
            (sport, dport)
        }
    } else {
        (0, 0)
    };

    Some(SkbTuple {
        remote_ip,
        remote_port,
        local_port,
        protocol,
        family,
    })
}

/// Resolves whether a dropped packet on an unconnected socket is TX (`true`)
/// or RX (`false`) by matching the socket's local port `sk_num` against the
/// packet's L4 `(sport, dport)`. Falls back to `default_egress` when
/// `sk_num == 0` or neither/both ports match.
#[inline(always)]
pub fn skb_egress_from_sk_num(sk_num: u16, l4_ports: [u8; 4], default_egress: bool) -> bool {
    if sk_num != 0 {
        let sport = u16::from_be_bytes([l4_ports[0], l4_ports[1]]);
        let dport = u16::from_be_bytes([l4_ports[2], l4_ports[3]]);
        if sport == sk_num && dport != sk_num {
            return true;
        }
        if dport == sk_num && sport != sk_num {
            return false;
        }
    }
    default_egress
}

/// Computes the byte offset of the L4 header relative to the IP header start
/// when `skb->transport_header` is unset or still equals `network_header`.
#[inline(always)]
pub fn fallback_l4_offset(ip_first_byte: u8) -> Option<usize> {
    match ip_first_byte >> 4 {
        4 => {
            let ihl = usize::from(ip_first_byte & 0x0f) * 4;
            if ihl >= 20 {
                Some(ihl)
            } else {
                None
            }
        }
        6 => Some(IP_HDR_BYTES),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
