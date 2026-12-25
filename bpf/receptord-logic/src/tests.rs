use super::*;

const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[test]
fn counter_delta_u64() {
    assert_eq!(add_delta_u64(100, 1_000, 1_500), (600, 1_500));
    assert_eq!(add_delta_u64(100, 7, 7), (100, 7));
    // Backward race values are ignored and leave `last` untouched.
    assert_eq!(add_delta_u64(100, 1_500, 1_400), (100, 1_500));
    assert_eq!(add_delta_u64(100, u64::MAX - 1, 3), (100, u64::MAX - 1));
}

#[test]
fn counter_delta_u32_wraps_at_u32_max() {
    assert_eq!(add_delta_u32(10, 5, 9), (14, 9));
    assert_eq!(add_delta_u32(10, 5, 5), (10, 5));
    // Backward race values are ignored and leave `last` untouched.
    assert_eq!(add_delta_u32(10, 100, 95), (10, 100));
    assert_eq!(add_delta_u32(10, 0x0000_0010, 0xffff_fff0), (10, 0x0000_0010));
    // segs_out is a u32: legitimate wraparound advances properly.
    assert_eq!(add_delta_u32(10, 0xffff_fff0, 0x0000_0010), (42, 0x0000_0010));
    assert_eq!(add_delta_u32(0, u32::MAX - 1, 2), (4, 2));
    assert_eq!(add_delta_u32(0, u32::MAX, 0), (1, 0));
    // The total is a u64 and keeps counting past u32::MAX.
    assert_eq!(
        add_delta_u32(u64::from(u32::MAX), 0, 1),
        (u64::from(u32::MAX) + 1, 1)
    );
}

#[test]
fn rtt_first_sample_seeds_min_and_max() {
    // With no samples the stored min and max are meaningless (zero-filled),
    // so the first sample sets both, even when it is above the stored min.
    assert_eq!(rtt_bounds(0, 0, 0, 250), (250, 250));
    assert_eq!(rtt_bounds(0, 7, 9, 250), (250, 250));
}

#[test]
fn rtt_later_samples_widen_the_bounds() {
    assert_eq!(rtt_bounds(1, 250, 250, 100), (100, 250));
    assert_eq!(rtt_bounds(2, 100, 250, 400), (100, 400));
    assert_eq!(rtt_bounds(3, 100, 400, 200), (100, 400));
}

#[test]
fn v4_mapped_round_trip() {
    let ip = v4_mapped([10, 1, 2, 3]);
    assert_eq!(ip, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 1, 2, 3]);
    assert!(is_v4_mapped(&ip));
    assert_eq!(v6_key_family(&ip), AF_INET);

    assert!(!is_v4_mapped(&LOOPBACK6));
    assert_eq!(v6_key_family(&LOOPBACK6), AF_INET6);
    // ::ffff:0:0/96 needs the ten zero bytes too.
    let mut not_mapped = ip;
    not_mapped[3] = 1;
    assert!(!is_v4_mapped(&not_mapped));
    let mut no_ffff = ip;
    no_ffff[10] = 0;
    assert!(!is_v4_mapped(&no_ffff));
}

#[test]
fn peer_constructors() {
    let p = Peer::v4([127, 0, 0, 1], 53);
    assert_eq!(p.ip, v4_mapped([127, 0, 0, 1]));
    assert_eq!((p.port, p.family), (53, AF_INET as u8));

    assert_eq!(Peer::v6(LOOPBACK6, 53).family, AF_INET6 as u8);
    // An IPv4-mapped IPv6 peer keys as AF_INET (FR-1.1).
    assert_eq!(Peer::v6(v4_mapped([127, 0, 0, 1]), 53).family, AF_INET as u8);
}

#[test]
fn fr15_port_zeroing() {
    // EGRESS keeps the remote port, INGRESS the local (service) port.
    assert_eq!(key_ports(false, 443), (443, 0));
    assert_eq!(key_ports(true, 8080), (0, 8080));
    assert_eq!(keyed_remote_port(false, 443), 443);
    assert_eq!(keyed_remote_port(true, 443), 0);
}

/// A `struct sockaddr_in` (family in native order, port and address in
/// network order): the 16 bytes `v4_name` reads, and no more.
fn sockaddr_in(family: u16, port: u16, addr: [u8; 4]) -> [u8; SOCKADDR_IN_BYTES] {
    let mut b = [0u8; SOCKADDR_IN_BYTES];
    b[0..2].copy_from_slice(&family.to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&addr);
    b
}

/// A `struct sockaddr_in6`: the 24 bytes (`SIN6_LEN_RFC2133`) `v6_name`
/// reads, through the end of `sin6_addr`.
fn sockaddr_in6(family: u16, port: u16, addr: [u8; 16]) -> [u8; SOCKADDR_IN6_BYTES] {
    let mut b = [0u8; SOCKADDR_IN6_BYTES];
    b[0..2].copy_from_slice(&family.to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[8..24].copy_from_slice(&addr);
    b
}

#[test]
fn sockaddr_in_parsing() {
    let name = sockaddr_in(AF_INET, 8125, [10, 0, 0, 9]);
    assert_eq!(v4_name(&name, 16), Some(Peer::v4([10, 0, 0, 9], 8125)));
    // udp_sendmsg takes AF_UNSPEC as AF_INET.
    let unspec = sockaddr_in(AF_UNSPEC, 8125, [10, 0, 0, 9]);
    assert_eq!(v4_name(&unspec, 16), Some(Peer::v4([10, 0, 0, 9], 8125)));
}

#[test]
fn sockaddr_in_rejections() {
    let name = sockaddr_in(AF_INET, 8125, [10, 0, 0, 9]);
    // Shorter than sizeof(struct sockaddr_in).
    assert_eq!(v4_name(&name, 15), None);
    assert_eq!(v4_name(&name, -1), None);
    // Wrong family.
    assert_eq!(v4_name(&sockaddr_in(AF_INET6, 8125, [10, 0, 0, 9]), 16), None);
    // Port 0.
    assert_eq!(v4_name(&sockaddr_in(AF_INET, 0, [10, 0, 0, 9]), 16), None);
}

#[test]
fn sockaddr_in6_parsing() {
    let name = sockaddr_in6(AF_INET6, 8125, LOOPBACK6);
    assert_eq!(v6_name(&name, 28), Some(V6Name::Peer(Peer::v6(LOOPBACK6, 8125))));
    assert_eq!(v6_name(&name, SOCKADDR_IN6_LEN), Some(V6Name::Peer(Peer::v6(LOOPBACK6, 8125))));
    // A v4-mapped destination parses, keyed AF_INET; the caller drops it
    // because udpv6_sendmsg hands it to udp_sendmsg.
    let mapped = sockaddr_in6(AF_INET6, 53, v4_mapped([127, 0, 0, 1]));
    assert_eq!(
        v6_name(&mapped, 28),
        Some(V6Name::Peer(Peer::v4([127, 0, 0, 1], 53)))
    );
    // AF_UNSPEC is dropped: the datagram goes to the connected peer.
    assert_eq!(v6_name(&sockaddr_in6(AF_UNSPEC, 0, [0; 16]), 2), Some(V6Name::Connected));
}

#[test]
fn sockaddr_in6_rejections() {
    let name = sockaddr_in6(AF_INET6, 8125, LOOPBACK6);
    // Shorter than offsetof(struct sockaddr, sa_data), or than
    // SIN6_LEN_RFC2133 for AF_INET6.
    assert_eq!(v6_name(&name, 1), None);
    assert_eq!(v6_name(&name, SOCKADDR_IN6_LEN - 1), None);
    // AF_INET goes to udp_sendmsg, any other family is rejected.
    assert_eq!(v6_name(&sockaddr_in6(AF_INET, 53, LOOPBACK6), 28), None);
    assert_eq!(v6_name(&sockaddr_in6(1, 53, LOOPBACK6), 28), None);
    // Port 0.
    assert_eq!(v6_name(&sockaddr_in6(AF_INET6, 0, LOOPBACK6), 28), None);
}

#[test]
fn v6_read_follows_family_and_length() {
    // AF_UNSPEC needs nothing more than the 2-byte family: the connected peer.
    assert_eq!(v6_read(AF_UNSPEC, 2), V6Read::Connected);
    assert_eq!(v6_read(AF_UNSPEC, 28), V6Read::Connected);
    // AF_INET6 is read (24 bytes) once the length covers them.
    assert_eq!(v6_read(AF_INET6, SOCKADDR_IN6_LEN), V6Read::Address);
    assert_eq!(v6_read(AF_INET6, 28), V6Read::Address);
    assert_eq!(v6_read(AF_INET6, SOCKADDR_IN6_LEN - 1), V6Read::Skip);
    assert_eq!(v6_read(AF_INET6, SOCKADDR_MIN_LEN), V6Read::Skip);
    // AF_INET is counted by udp_sendmsg, not here; other families are rejected.
    assert_eq!(v6_read(AF_INET, SOCKADDR_IN_LEN), V6Read::Skip);
    assert_eq!(v6_read(AF_INET, 28), V6Read::Skip);
    assert_eq!(v6_read(1, 28), V6Read::Skip);
    // Not even the family is there.
    assert_eq!(v6_read(AF_UNSPEC, SOCKADDR_MIN_LEN - 1), V6Read::Skip);
    assert_eq!(v6_read(AF_INET6, -1), V6Read::Skip);
}

#[test]
fn parsers_need_no_more_than_namelen_covers() {
    // The sensor reads SOCKADDR_IN_BYTES or SOCKADDR_IN6_BYTES from msg_name
    // and only when namelen covers them: a 16-byte sockaddr_in at the end of a
    // mapped region must not be read past its end. No parser may therefore
    // use a result when namelen is shorter than the bytes it read.
    let v4 = sockaddr_in(AF_INET, 53, [10, 0, 0, 1]);
    let v6 = sockaddr_in6(AF_INET6, 53, LOOPBACK6);
    for namelen in -1..=40 {
        if v4_name(&v4, namelen).is_some() {
            assert!(namelen >= SOCKADDR_IN_BYTES as i32, "v4_name namelen {namelen}");
        }
        if v6_read(AF_INET6, namelen) == V6Read::Address {
            assert!(namelen >= SOCKADDR_IN6_BYTES as i32, "v6_read namelen {namelen}");
        }
        if let Some(V6Name::Peer(_)) = v6_name(&v6, namelen) {
            assert!(namelen >= SOCKADDR_IN6_BYTES as i32, "v6_name namelen {namelen}");
        }
        // Whatever the family, the 2 bytes of it are never taken from less.
        for family in [AF_UNSPEC, AF_INET, AF_INET6, 1] {
            if v6_read(family, namelen) != V6Read::Skip {
                assert!(namelen >= SOCKADDR_MIN_LEN, "v6_read family {family} namelen {namelen}");
            }
        }
    }
    // The two sizes are the kernel's: sizeof(struct sockaddr_in) and
    // SIN6_LEN_RFC2133.
    assert_eq!((SOCKADDR_IN_BYTES, SOCKADDR_IN6_BYTES), (16, 24));
}

/// The first IP_PREFIX bytes of an IPv4 header (no options) followed by the
/// start of the UDP header.
fn ipv4_header(saddr: [u8; 4]) -> [u8; IP_PREFIX] {
    let mut b = [0u8; IP_PREFIX];
    b[0] = 0x45; // version 4, IHL 5
    b[9] = 17;
    b[12..16].copy_from_slice(&saddr);
    b[16..20].copy_from_slice(&[192, 0, 2, 1]); // daddr
    b
}

fn ipv6_header(saddr: [u8; 16]) -> [u8; IP_PREFIX] {
    let mut b = [0u8; IP_PREFIX];
    b[0] = 0x60; // version 6
    b[6] = 17;
    b[8..24].copy_from_slice(&saddr);
    b
}

#[test]
fn ip_header_selected_by_version_nibble() {
    let sport = 8080u16.to_be_bytes();
    assert_eq!(
        ip_udp_source(&ipv4_header([10, 0, 0, 5]), sport),
        Some(Peer::v4([10, 0, 0, 5], 8080))
    );
    assert_eq!(
        ip_udp_source(&ipv6_header(LOOPBACK6), sport),
        Some(Peer::v6(LOOPBACK6, 8080))
    );
    // An IPv6 header whose source is v4-mapped keys as AF_INET.
    assert_eq!(
        ip_udp_source(&ipv6_header(v4_mapped([10, 0, 0, 5])), sport).map(|p| p.family),
        Some(AF_INET as u8)
    );
    // The low nibble (IHL, traffic class) does not matter.
    let mut v4_options = ipv4_header([10, 0, 0, 5]);
    v4_options[0] = 0x4f;
    assert_eq!(ip_udp_source(&v4_options, sport), Some(Peer::v4([10, 0, 0, 5], 8080)));
    let mut bad = ipv4_header([10, 0, 0, 5]);
    bad[0] = 0x55;
    assert_eq!(ip_udp_source(&bad, sport), None);
    assert_eq!(ip_udp_source(&[0; IP_PREFIX], sport), None);
}

#[test]
fn udp_source_port_is_network_order() {
    // 0x1f90 = 8080 on the wire; read as a little-endian u16 it would be 36895.
    let p = ip_udp_source(&ipv4_header([10, 0, 0, 5]), [0x1f, 0x90]).unwrap();
    assert_eq!(p.port, 8080);
    let p = ip_udp_source(&ipv4_header([10, 0, 0, 5]), [0x00, 0x35]).unwrap();
    assert_eq!(p.port, 53);
}

#[test]
fn ratelimit_burst_and_steady_refill() {
    // rate = 1000/s (1 ms per token), burst = 3.
    let (ok, mut last, mut tok) = ratelimit_allow(0, 0, 10_000_000, 1000, 3);
    assert!(ok);
    assert_eq!((last, tok), (10_000_000, 2));

    // Exhaust remaining burst at the same timestamp.
    for want_tok in [1u32, 0u32] {
        let (allowed, l, t) = ratelimit_allow(last, tok, 10_000_000, 1000, 3);
        assert!(allowed);
        assert_eq!((l, t), (10_000_000, want_tok));
        last = l;
        tok = t;
    }
    // 4th event in the same ms is rate-limited.
    let (allowed, l, t) = ratelimit_allow(last, tok, 10_500_000, 1000, 3);
    assert!(!allowed);
    assert_eq!((l, t), (10_000_000, 0));

    // At +1.2 ms, 1 token refills and last advances by 1.0 ms (preserving 0.2 ms).
    let (allowed, l, t) = ratelimit_allow(last, tok, 11_200_000, 1000, 3);
    assert!(allowed);
    assert_eq!((l, t), (11_000_000, 0));
    last = l;
    tok = t;

    // 0.8 ms later (12.0 ms), another token is ready because the 0.2 ms remainder was kept.
    let (allowed, l, t) = ratelimit_allow(last, tok, 12_000_000, 1000, 3);
    assert!(allowed);
    assert_eq!((l, t), (12_000_000, 0));

    // Long idle (1 year) caps tokens at burst without overflowing u64.
    let one_year_ns = 365u64 * 24 * 3600 * 1_000_000_000;
    let (allowed, l, t) = ratelimit_allow(l, t, 12_000_000 + one_year_ns, 1000, 3);
    assert!(allowed);
    assert_eq!((l, t), (12_000_000 + one_year_ns, 2));
}

#[test]
fn ratelimit_defaults_and_disabled() {
    // 0/0 selects SRS FR-2.5 defaults (2000/s, burst 256).
    let (ok, last, tok) = ratelimit_allow(0, 0, 1_000_000, 0, 0);
    assert!(ok);
    assert_eq!((last, tok), (1_000_000, DEFAULT_RATELIMIT_BURST - 1));

    // RATELIMIT_DISABLED never throttles and leaves state untouched.
    let (ok, last, tok) = ratelimit_allow(42, 0, 42, RATELIMIT_DISABLED, 1);
    assert!(ok);
    assert_eq!((last, tok), (42, 0));
}

#[test]
fn zero_window_edge_triggers_once_and_rearms() {
    const BIT: u32 = 2;
    let flags = 8u32; // DIRECTION_SET
    // Non-zero window: no event, bit stays clear.
    assert_eq!(zw_edge(flags, BIT, 65535), (flags, false));
    // Transition to zero: emits once and sets bit.
    assert_eq!(zw_edge(flags, BIT, 0), (flags | BIT, true));
    // Stays zero: suppressed.
    assert_eq!(zw_edge(flags | BIT, BIT, 0), (flags | BIT, false));
    // Reopens: clears bit, no event.
    assert_eq!(zw_edge(flags | BIT, BIT, 1024), (flags, false));
    // Drops to zero again: emits a second edge.
    assert_eq!(zw_edge(flags, BIT, 0), (flags | BIT, true));
}

#[test]
fn tcp_v4_uaddr_requires_af_inet() {
    let valid = sockaddr_in(AF_INET, 443, [192, 0, 2, 1]);
    assert_eq!(tcp_v4_uaddr(&valid, 16), Some(Peer::v4([192, 0, 2, 1], 443)));
    assert_eq!(tcp_v4_uaddr(&sockaddr_in(AF_UNSPEC, 443, [192, 0, 2, 1]), 16), None);
    assert_eq!(tcp_v4_uaddr(&valid, 15), None);
    assert_eq!(tcp_v4_uaddr(&sockaddr_in(AF_INET, 0, [192, 0, 2, 1]), 16), None);
}

#[test]
fn listen_overflow_classification() {
    assert_eq!(listen_overflow_reason(0, 128, 0), None);
    assert_eq!(listen_overflow_reason(128, 128, 127), None);
    // Accept queue full: ack_backlog > max_ack_backlog.
    assert_eq!(listen_overflow_reason(129, 128, 0), Some(LISTEN_OVERFLOW_ACCEPT_QUEUE));
    // Accept queue takes precedence when both are full.
    assert_eq!(listen_overflow_reason(129, 128, 128), Some(LISTEN_OVERFLOW_ACCEPT_QUEUE));
    // SYN queue at capacity: qlen >= max_ack_backlog.
    assert_eq!(listen_overflow_reason(0, 128, 128), Some(LISTEN_OVERFLOW_SYN_QUEUE));
    assert_eq!(listen_overflow_reason(0, 0, 0), Some(LISTEN_OVERFLOW_SYN_QUEUE));
    // Negative qlen (defensive) does not trigger SYN overflow.
    assert_eq!(listen_overflow_reason(0, 0, -1), None);
}

#[test]
fn parse_skb_tuple_ipv4_and_ipv6() {
    let mut v4 = [0u8; IP_HDR_BYTES];
    v4[0] = 0x45;
    v4[9] = IPPROTO_TCP;
    v4[12..16].copy_from_slice(&[10, 0, 0, 1]);
    v4[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let ports = [0x1f, 0x90, 0x01, 0xbb]; // sport=8080, dport=443

    // Ingress: remote=src, local_port=dport.
    assert_eq!(
        parse_skb_tuple(&v4, ports, false),
        Some(SkbTuple {
            remote_ip: v4_mapped([10, 0, 0, 1]),
            remote_port: 8080,
            local_port: 443,
            protocol: IPPROTO_TCP,
            family: AF_INET as u8,
        })
    );
    // Egress: remote=dst, local_port=sport.
    assert_eq!(
        parse_skb_tuple(&v4, ports, true),
        Some(SkbTuple {
            remote_ip: v4_mapped([10, 0, 0, 2]),
            remote_port: 443,
            local_port: 8080,
            protocol: IPPROTO_TCP,
            family: AF_INET as u8,
        })
    );
    // Non-TCP/UDP zeroes ports.
    v4[9] = 1; // ICMP
    let icmp = parse_skb_tuple(&v4, ports, false).unwrap();
    assert_eq!((icmp.protocol, icmp.remote_port, icmp.local_port), (1, 0, 0));

    // IPv6.
    let mut v6 = [0u8; IP_HDR_BYTES];
    v6[0] = 0x60;
    v6[6] = IPPROTO_UDP;
    v6[8..24].copy_from_slice(&LOOPBACK6);
    let mut dst6 = LOOPBACK6;
    dst6[15] = 2;
    v6[24..40].copy_from_slice(&dst6);
    assert_eq!(
        parse_skb_tuple(&v6, ports, false),
        Some(SkbTuple {
            remote_ip: LOOPBACK6,
            remote_port: 8080,
            local_port: 443,
            protocol: IPPROTO_UDP,
            family: AF_INET6 as u8,
        })
    );
    assert_eq!(
        parse_skb_tuple(&v6, ports, true),
        Some(SkbTuple {
            remote_ip: dst6,
            remote_port: 443,
            local_port: 8080,
            protocol: IPPROTO_UDP,
            family: AF_INET6 as u8,
        })
    );
    assert_eq!(fallback_l4_offset(0x45), Some(20));
    assert_eq!(fallback_l4_offset(0x46), Some(24));
    assert_eq!(fallback_l4_offset(0x44), None);
    assert_eq!(fallback_l4_offset(0x60), Some(40));
    assert_eq!(fallback_l4_offset(0x00), None);
}

#[test]
fn skb_egress_from_sk_num_resolves_tx_rx_and_ambiguity() {
    // sport = 8080 (0x1f90), dport = 443 (0x01bb)
    let ports = [0x1f, 0x90, 0x01, 0xbb];
    // sk_num matches sport -> TX (egress = true), even if default is false.
    assert!(skb_egress_from_sk_num(8080, ports, false));
    // sk_num matches dport -> RX (egress = false), even if default is true.
    assert!(!skb_egress_from_sk_num(443, ports, true));
    // sk_num == 0 or matches neither -> falls back to default.
    assert!(skb_egress_from_sk_num(0, ports, true));
    assert!(!skb_egress_from_sk_num(0, ports, false));
    assert!(skb_egress_from_sk_num(9999, ports, true));
    assert!(!skb_egress_from_sk_num(9999, ports, false));
    // Ambiguous (sport == dport == sk_num) -> falls back to default.
    let same = [0x1f, 0x90, 0x1f, 0x90];
    assert!(skb_egress_from_sk_num(8080, same, true));
    assert!(!skb_egress_from_sk_num(8080, same, false));
}
