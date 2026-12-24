//! The map inventory of docs/SRS.md §5.1 and the `RECEPTOR_CONFIG` global.
//!
//! Every map is a BTF-style definition (`.maps` section), which carries its
//! key and value types in BTF; `SOCK_CTX` cannot be created without them.
//! Symbol names are the ELF names userspace looks up, so they must not change.
//! `internal/abi/check.go` checks each map's type and key/value sizes against
//! the Go ABI before anything is loaded.

use aya_ebpf::{
    btf_maps::{Array, HashMap, LruPerCpuHashMap, PerCpuArray, RingBuf, SkStorage},
    macros::btf_map,
    Global,
};

use crate::{
    abi::{FlowKey, FlowMetrics, PrecursorEvent, RateLimitState, ReceptorCounters, SockCtx},
    layout::ReceptorConfig,
};

/// Entries in each epoch flow map (subject to the NFR-4 memory budget).
pub const FLOW_STATS_ENTRIES: usize = 32_768;
/// `PRECURSOR_EVENTS` size in bytes (512 KiB).
pub const PRECURSOR_EVENTS_BYTES: usize = 512 * 1024;
/// Entries in `DROP_REASON_FILTER`.
pub const DROP_REASON_FILTER_ENTRIES: usize = 512;

/// Epoch 0 of the double-buffered per-window flow aggregation.
#[btf_map]
pub static FLOW_STATS_0: LruPerCpuHashMap<FlowKey, FlowMetrics, FLOW_STATS_ENTRIES> =
    LruPerCpuHashMap::new();

/// Epoch 1 of the double-buffered per-window flow aggregation.
#[btf_map]
pub static FLOW_STATS_1: LruPerCpuHashMap<FlowKey, FlowMetrics, FLOW_STATS_ENTRIES> =
    LruPerCpuHashMap::new();

/// Active epoch selector (0 or 1); written only by userspace.
#[btf_map]
pub static FLOW_EPOCH: Array<u32, 1> = Array::new();

/// Per-socket direction decision, flow key and counter snapshots. aya's
/// `SkStorage` fixes the flags to `BPF_F_NO_PREALLOC` and `max_entries` to 0.
#[btf_map]
pub static SOCK_CTX: SkStorage<SockCtx> = SkStorage::new();

/// Precursor events pushed to userspace.
#[btf_map]
pub static PRECURSOR_EVENTS: RingBuf<PrecursorEvent, PRECURSOR_EVENTS_BYTES> = RingBuf::new();

/// Per-CPU token bucket for precursor emission (FR-2.5).
#[btf_map]
pub static PRECURSOR_RATELIMIT: PerCpuArray<RateLimitState, 1> = PerCpuArray::new();

/// Actionable `skb_drop_reason` values, filled by userspace from kernel BTF.
#[btf_map]
pub static DROP_REASON_FILTER: HashMap<u32, u8, DROP_REASON_FILTER_ENTRIES> = HashMap::new();

/// Per-CPU self-health counters.
#[btf_map]
pub static RECEPTOR_TELEMETRY: PerCpuArray<ReceptorCounters, 1> = PerCpuArray::new();

/// Startup configuration, a `.rodata` global rewritten by userspace before
/// load. `Global::load` is a volatile read, so the compiler cannot fold the
/// all-zero initial value into the programs.
#[unsafe(no_mangle)]
pub static RECEPTOR_CONFIG: Global<ReceptorConfig> =
    // SAFETY: ReceptorConfig is plain integers; all-zero is a valid value
    // ("no field resolved").
    Global::new(unsafe { core::mem::zeroed() });
