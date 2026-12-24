//! Placeholder programs for the Phase-0 toolchain gate (feature `gate`), one
//! per attach type receptord uses. They exist to prove that aya-built program
//! and map sections load and attach through cilium/ebpf; each touches every
//! map and `RECEPTOR_CONFIG` once and writes nothing. The gate probes replace
//! them.

use core::{ffi::c_void, hint::black_box, ptr};

use aya_ebpf::{
    helpers::generated::bpf_sk_storage_get,
    macros::{btf_tracepoint, fentry, fexit},
    programs::{BtfTracePointContext, FEntryContext, FExitContext},
};

use crate::{abi::FlowKey, maps::*};

#[fentry(function = "tcp_sendmsg")]
pub fn gate_fentry(ctx: FEntryContext) -> u32 {
    touch_all(ctx.arg(0));
    0
}

#[fexit(function = "tcp_v4_connect")]
pub fn gate_fexit(ctx: FExitContext) -> u32 {
    touch_all(ctx.arg(0));
    0
}

#[btf_tracepoint(function = "inet_sock_set_state")]
pub fn gate_tp_btf(ctx: BtfTracePointContext) -> u32 {
    touch_all(ctx.arg(0));
    0
}

/// Looks up every map once (reserve + discard for the ring buffer) and reads
/// the config. `sk` is the hook's `struct sock *` argument, which the
/// `SOCK_CTX` lookup needs.
#[inline(always)]
fn touch_all(sk: *mut c_void) {
    let key = FlowKey {
        cgroup_id: 0,
        remote_ip: [0; 16],
        remote_port: 0,
        local_port: 0,
        protocol: 0,
        direction: 0,
        family: 0,
        _pad: 0,
    };
    black_box(FLOW_STATS_0.get_ptr(&key));
    black_box(FLOW_STATS_1.get_ptr(&key));
    black_box(FLOW_EPOCH.get_ptr(0));
    black_box(PRECURSOR_RATELIMIT.get_ptr(0));
    black_box(DROP_REASON_FILTER.get_ptr(&0));
    black_box(RECEPTOR_TELEMETRY.get_ptr(0));

    // aya's SkStorage accessors take a sock_addr context, so call the helper
    // directly. Flags 0: look up only, never create.
    // SAFETY: the map pointer is the map definition the loader relocates;
    // `sk` is a BTF-typed socket pointer from the hook's arguments.
    black_box(unsafe {
        bpf_sk_storage_get(
            ptr::from_ref(&SOCK_CTX).cast_mut().cast(),
            sk,
            ptr::null_mut(),
            0,
        )
    });

    if let Some(entry) = PRECURSOR_EVENTS.reserve(0) {
        entry.discard(0);
    }

    black_box(RECEPTOR_CONFIG.load().layout.sk_family.present);
}
