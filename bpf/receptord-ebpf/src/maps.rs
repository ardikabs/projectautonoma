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
/// load. Individual fields are read via `cfg_loc!` / `cfg_ratelimit()` using
/// volatile pointer loads so the compiler neither constant-folds the zero
/// initializer nor copies the entire 240-byte struct onto the BPF stack.
#[unsafe(no_mangle)]
pub static RECEPTOR_CONFIG: Global<ReceptorConfig> =
    // SAFETY: ReceptorConfig is plain integers; all-zero is a valid value
    // ("no field resolved").
    Global::new(unsafe { core::mem::zeroed() });

/// Pointer to the `.rodata` `ReceptorConfig` global without copying it onto
/// the BPF stack. `Global<T>` is `#[repr(transparent)]` around
/// `MaybeUninit<T>`, so casting `&RECEPTOR_CONFIG` preserves the `.rodata`
/// symbol address.
#[inline(always)]
pub fn config_ptr() -> *const ReceptorConfig {
    core::ptr::from_ref(&RECEPTOR_CONFIG).cast::<ReceptorConfig>()
}

/// Reads the precursor rate-limit parameters directly from `.rodata`.
#[allow(dead_code)]
#[inline(always)]
pub fn cfg_ratelimit() -> (u32, u32) {
    let base = config_ptr();
    // SAFETY: `RECEPTOR_CONFIG` is a static `.rodata` `ReceptorConfig`
    // rewritten by userspace before load; volatile loads prevent folding the
    // all-zero initial value.
    unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!((*base).ratelimit_rate_per_sec)),
            core::ptr::read_volatile(core::ptr::addr_of!((*base).ratelimit_burst)),
        )
    }
}

/// Reads one `FieldLoc` directly from `.rodata` as two scalar `u32` volatile
/// loads so LLVM keeps it in registers without allocating stack slots.
#[inline(always)]
pub unsafe fn read_field_loc(ptr: *const crate::layout::FieldLoc) -> crate::layout::FieldLoc {
    let raw = ptr.cast::<u32>();
    let offset = core::ptr::read_volatile(raw);
    let [bit_shift, bit_size, size, present] = core::ptr::read_volatile(raw.add(1)).to_ne_bytes();
    crate::layout::FieldLoc {
        offset,
        bit_shift,
        bit_size,
        size,
        present,
    }
}

/// Reads a single `FieldLoc` (8 bytes) directly from `RECEPTOR_CONFIG.layout`
/// via scalar volatile loads, avoiding any struct copy onto the BPF stack.
macro_rules! cfg_loc {
    ($field:ident) => {{
        let base = $crate::maps::config_ptr();
        // SAFETY: `RECEPTOR_CONFIG` is a static `.rodata` `ReceptorConfig`
        // rewritten by userspace before load; volatile loads prevent folding
        // the all-zero initial value.
        unsafe { $crate::maps::read_field_loc(core::ptr::addr_of!((*base).layout.$field)) }
    }};
}
pub(crate) use cfg_loc;
