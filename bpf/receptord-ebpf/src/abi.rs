//! Map key/value types shared with userspace (docs/SRS.md §5.2).
//!
//! Go mirrors every type here in `internal/abi/abi.go`. The layout is a binary
//! contract: field order, sizes and offsets are fixed, and there is no implicit
//! padding (explicit `_pad` fields are always zero). The `assert_layout!`
//! items below turn any drift into a compile error.

/// Asserts, at compile time, the size of `$ty` and the byte offset of each
/// listed field. A mismatch fails the build with a message naming the field.
macro_rules! assert_layout {
    ($ty:ty, size = $size:expr, { $($field:ident = $offset:expr),+ $(,)? }) => {
        const _: () = {
            assert!(
                core::mem::size_of::<$ty>() == $size,
                concat!("size of ", stringify!($ty), " does not match the ABI")
            );
            $(
                assert!(
                    core::mem::offset_of!($ty, $field) == $offset,
                    concat!("offset of ", stringify!($ty), ".", stringify!($field),
                            " does not match the ABI")
                );
            )+
        };
    };
}
pub(crate) use assert_layout;

pub const DIRECTION_UNSPECIFIED: u8 = 0;
pub const DIRECTION_INGRESS: u8 = 1;
pub const DIRECTION_EGRESS: u8 = 2;

pub const SIGNAL_ZERO_WIN_LOCAL: u8 = 1;
pub const SIGNAL_ZERO_WIN_REMOTE: u8 = 2;
pub const SIGNAL_SKB_DROP: u8 = 3;
pub const SIGNAL_LISTEN_OVERFLOW: u8 = 4;
pub const SIGNAL_CONNECT_FAILURE: u8 = 5;

pub const LISTEN_OVERFLOW_ACCEPT_QUEUE: u32 = 1;
pub const LISTEN_OVERFLOW_SYN_QUEUE: u32 = 2;

// `SockCtx::flags` bits.

/// The socket's `connect()` attempt was counted at `CLOSE -> SYN_SENT`.
pub const ATTEMPT_RECORDED: u32 = 1;
/// A `SIGNAL_ZERO_WIN_LOCAL` edge was emitted and has not re-armed yet.
pub const ZW_LOCAL_ACTIVE: u32 = 2;
/// A `SIGNAL_ZERO_WIN_REMOTE` edge was emitted and has not re-armed yet.
pub const ZW_REMOTE_ACTIVE: u32 = 4;
/// `key` (and with it the direction) and the counter snapshots are set. A
/// `SockCtx` that `bpf_sk_storage_get` just created is all zero, so this bit
/// tells a new entry from an initialised one.
pub const DIRECTION_SET: u32 = 8;
/// `tcp_v4_connect` or `tcp_v6_connect` is currently executing on this socket;
/// `on_close` defers synchronous connect failure handling to `fexit`.
pub const IN_CONNECT: u32 = 16;

/// Flow identity within an epoch map.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FlowKey {
    pub cgroup_id: u64,      // 0..8   : owning socket cgroup v2 kernfs id
    pub remote_ip: [u8; 16], // 8..24  : IPv6 or IPv4-mapped (::ffff:a.b.c.d)
    pub remote_port: u16,    // 24..26 : host byte order; 0 for ingress
    pub local_port: u16,     // 26..28 : service port for ingress; 0 for egress
    pub protocol: u8,        // 28..29 : 6 = TCP, 17 = UDP
    pub direction: u8,       // 29..30 : 1 = ingress, 2 = egress
    pub family: u8,          // 30..31 : 2 = AF_INET, 10 = AF_INET6
    pub _pad: u8,            // 31..32 : always 0
}

assert_layout!(FlowKey, size = 32, {
    cgroup_id = 0,
    remote_ip = 8,
    remote_port = 24,
    local_port = 26,
    protocol = 28,
    direction = 29,
    family = 30,
    _pad = 31,
});

/// Per-window flow values (the epoch map is drained every window).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FlowMetrics {
    pub tx_bytes: u64,          // 0..8
    pub rx_bytes: u64,          // 8..16
    pub tx_packets: u64,        // 16..24
    pub rx_packets: u64,        // 24..32
    pub srtt_sum_us: u64,       // 32..40 : sum of (srtt_us >> 3) samples
    pub srtt_min_us: u32,       // 40..44 : valid only when srtt_samples > 0
    pub srtt_max_us: u32,       // 44..48 : valid only when srtt_samples > 0
    pub srtt_samples: u32,      // 48..52
    pub retransmits: u32,       // 52..56
    pub connect_attempts: u32,  // 56..60
    pub connect_successes: u32, // 60..64
    pub connect_failures: u32,  // 64..68
    pub active_closes: u32,     // 68..72
}

assert_layout!(FlowMetrics, size = 72, {
    tx_bytes = 0,
    rx_bytes = 8,
    tx_packets = 16,
    rx_packets = 24,
    srtt_sum_us = 32,
    srtt_min_us = 40,
    srtt_max_us = 44,
    srtt_samples = 48,
    retransmits = 52,
    connect_attempts = 56,
    connect_successes = 60,
    connect_failures = 64,
    active_closes = 68,
});

/// Per-socket state kept in `SOCK_CTX`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct SockCtx {
    pub key: FlowKey,             // 0..32  : direction-resolved flow key
    pub last_bytes_acked: u64,    // 32..40 : TCP snapshot, tx_bytes delta
    pub last_bytes_received: u64, // 40..48 : TCP snapshot, rx_bytes delta
    pub last_segs_out: u32,       // 48..52 : TCP snapshot, tx_packets delta
    pub last_segs_in: u32,        // 52..56 : TCP snapshot, rx_packets delta
    pub flags: u32,               // 56..60 : ATTEMPT_RECORDED, ZW_LOCAL_ACTIVE, ZW_REMOTE_ACTIVE, DIRECTION_SET, IN_CONNECT
    pub _pad: u32,                // 60..64
}

assert_layout!(SockCtx, size = 64, {
    key = 0,
    last_bytes_acked = 32,
    last_bytes_received = 40,
    last_segs_out = 48,
    last_segs_in = 52,
    flags = 56,
    _pad = 60,
});

/// One record on the `PRECURSOR_EVENTS` ring buffer.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct PrecursorEvent {
    pub ktime_ns: u64,       // 0..8   : bpf_ktime_get_ns()
    pub cgroup_id: u64,      // 8..16  : socket-owner cgroup id (0 if no socket)
    pub remote_ip: [u8; 16], // 16..32
    pub remote_port: u16,    // 32..34 : actual port, no zeroing
    pub local_port: u16,     // 34..36 : actual port, no zeroing
    pub reason_code: u32,    // 36..40 : skb_drop_reason, positive errno, or listen-overflow code
    pub protocol: u8,        // 40..41 : 6 = TCP, 17 = UDP
    pub direction: u8,       // 41..42 : 1 = ingress, 2 = egress
    pub signal_kind: u8,     // 42..43 : one of the SIGNAL_* constants
    pub family: u8,          // 43..44
    pub _pad: u32,           // 44..48
}

assert_layout!(PrecursorEvent, size = 48, {
    ktime_ns = 0,
    cgroup_id = 8,
    remote_ip = 16,
    remote_port = 32,
    local_port = 34,
    reason_code = 36,
    protocol = 40,
    direction = 41,
    signal_kind = 42,
    family = 43,
    _pad = 44,
});

/// Per-CPU token bucket for precursor events.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct RateLimitState {
    pub last_refill_ns: u64, // 0..8
    pub tokens: u32,         // 8..12
    pub _pad: u32,           // 12..16
}

assert_layout!(RateLimitState, size = 16, {
    last_refill_ns = 0,
    tokens = 8,
    _pad = 12,
});

/// Per-CPU self-health counters.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ReceptorCounters {
    pub ringbuf_dropped: u64,       // 0..8   : RingBuf::reserve failures
    pub skb_events_filtered: u64,   // 8..16  : kfree_skb events discarded as benign
    pub sock_ctx_misses: u64,       // 16..24 : SOCK_CTX get/create failures
    pub precursor_ratelimited: u64, // 24..32 : suppressed events
}

assert_layout!(ReceptorCounters, size = 32, {
    ringbuf_dropped = 0,
    skb_events_filtered = 8,
    sock_ctx_misses = 16,
    precursor_ratelimited = 24,
});
