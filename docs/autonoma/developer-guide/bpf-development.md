# BPF development

The kernel side is written in Rust using `aya-ebpf` 0.3.0 targeting
`bpfel-unknown-none`, and loaded from Go with `cilium/ebpf` v0.22.0. The BPF
crate lives in `bpf/receptord-ebpf` (`#![no_std]`, `#![no_main]`). Pure helper
logic shared with the sensors lives in `bpf/receptord-logic`, where it runs
normal host unit tests. If any of the kernel or eBPF terms below are unfamiliar,
start with the [eBPF and kernel jargon guide](../reference/bpf-jargon.md).

## Program and map definitions

Production sensors live in `bpf/receptord-ebpf/src/sensors/` across `mod.rs`,
`common.rs`, `tcp.rs`, `listen.rs`, `udp.rs`, and `skb.rs`. Programs use Aya's
`#[btf_tracepoint(function = "...")]`, `#[fentry(function = "...")]`, and
`#[fexit(function = "...")]` macros. The Rust function name becomes the BPF
program name seen by the loader and `bpftool`. Because the kernel truncates
program names to 15 characters, `TestProductionProgramSet` in
`internal/agent/programs_test.go` enforces the 15-character limit across all 15
production programs:

- Four `tp_btf` programs: `tcp_set_state`, `tcp_probe`, `tcp_retransmit`, and
  `skb_drop` (`skb_drop` is omitted before load on kernels below 5.17 that lack
  a `kfree_skb` reason argument).
- Eleven optional `fentry`/`fexit` trampoline programs: `tcp_v4_conn_in`,
  `tcp_v6_conn_in`, `tcp_v4_connect`, `tcp_v6_connect`, `tcp_sendmsg` (on
  `tcp_sendmsg_locked`), `tcp_conn_req`, `tcp_v4_syn_recv`, `tcp_v6_syn_recv`,
  `udp_sendmsg`, `udp_v6_sendmsg`, and `udp_recv`.

Maps are defined with `#[btf_map]` in `src/maps.rs` (placed in the `.maps`
section). Userspace looks them up by ELF symbol name, so renaming a map breaks
the contract. `SOCK_CTX` also requires BTF for its value type, which
`#[btf_map]` emits automatically.

`RECEPTOR_CONFIG` is a `#[unsafe(no_mangle)]` `Global<ReceptorConfig>` placed
in `.rodata` and zero-initialized in the ELF. `Global::load` performs a
volatile read so LLVM cannot constant-fold the initial zeroes into the
programs. Exporting `LICENSE` as `"GPL\0"` enables GPL-only helpers and causes
`bpf-linker` to emit the `.BTF` section.

Building without Cargo features compiles only `src/sensors`. Building with
`--features gate` compiles only `src/gate.rs` (Phase-0 probe programs). The two
builds share no programs.

## Reading kernel fields: kread and injected offsets

The Rust BPF toolchain emits no CO-RE field relocations. Both committed objects
report `CoreRelocCount = 0` (checked by `internal/gate` and documented in
[docs/phase0-gate.md](../../phase0-gate.md)). Kernel struct layouts genuinely
move across kernel releases (for example, `sk_cgrp_data.cgroup` sits at offset
688 on Linux 5.15 and at 648 on 6.1 and 6.8), so hardcoded offsets break.
Instead, `receptord` injects offsets from userspace before load:

1. At startup, `kernlayout.Resolve(btf.LoadKernelSpec())` in
   `internal/kernlayout/resolve.go` resolves all 28 fields of
   `abi.KernelLayout` by root struct name and dotted member path, such as
   `("sock", "sk_cgrp_data.cgroup")`. Unnamed structs and unions are searched
   recursively because C exposes their members in the enclosing scope. Named
   nested structs are entered only when listed in the path. Typedefs and type
   qualifiers are unwrapped, while pointers stop the traversal.
2. Each resolved member becomes an 8-byte `FieldLoc` holding the byte `offset`
   from the root type, `bit_shift` and `bit_size` for single-byte bitfields,
   the field `size` (1, 2, 4, 8, or 16 bytes, with pointers recorded as 8), and
   a `present` flag.
3. Before loading, `bpfload.InstantiateWith` writes `abi.ReceptorConfig` (the
   224-byte `KernelLayout` plus two 4-byte rate-limit parameters, 232 bytes
   total) into `RECEPTOR_CONFIG` via `injectConfig`. Because `.rodata` is
   frozen at load time, the verifier treats every offset and `present` flag as
   a constant and prunes dead branches.
4. Sensors read fields through `src/kread.rs`, which calls
   `bpf_probe_read_kernel` at `base + loc.offset` using a pointer to the field's
   root type.

Separately, `kernlayout.ResolveDropReasons` (`internal/kernlayout/dropreason.go`)
inspects `btf_trace_kfree_skb` and `enum skb_drop_reason` in kernel BTF to
check whether `kfree_skb` has a reason parameter and to populate
`DROP_REASON_FILTER` before attaching `skb_drop`.

The `kread` module provides `read_u8`, `read_u16`, `read_u32`, `read_u64`,
`read_ptr`, `read_bytes16`, `read_array::<N>`, and `read_bits`. Every reader
validates the `FieldLoc` before reading and returns an error instead of wrong
bytes:

- `ENOENT` (-2) if `loc.present == 0`.
- `EINVAL` (-22) if the reader does not match the location's width or bitfield
  shape (such as calling `read_u16` on a bitfield or `read_u32` on a 2-byte
  field).
- The underlying helper error if the kernel pointer cannot be read.

`read_bits` handles both bitfields and plain 1-byte fields (`bit_size == 0` and
`size == 1`), so `sk_userlocks` uses one reader across kernels. In
`sensors/common.rs`, `sk_protocol` dispatches between `read_bits`, `read_u8`,
and `read_u16` based on `FieldLoc` because `sk_protocol` is a `u16` on recent
kernels and a bitfield on older ones.

Pointer chains read each hop against its own root type. For example,
`owner_cgroup` in `sensors/common.rs` reads `sk_cgroup` with `read_ptr` from
`sk`, then reads `cgroup_kn` with `read_ptr` from `cgroup`, and finally reads
`kn_id` with `read_u64` from `kernfs_node`.

`kernlayout.Resolve` returns every field it resolved alongside a joined error
listing any missing fields. `agent.Run` treats any resolution error as fatal,
so all 28 fields must resolve on every supported kernel.

## Verifier pitfalls

These constraints come from [docs/phase0-gate.md](../../phase0-gate.md) and
verifier failures encountered while building the sensors.

### Consume `kread` results directly

Never copy or `black_box` a whole `Result` returned by `kread`. Doing so leaves
uninitialized padding inside the `Err` variant, which the verifier rejects with
`R2 !read_ok`. Unpack each result immediately with `if let Ok(v) = ...`,
`let Ok(v) = ... else`, `match`, or `unwrap_or`, and write fields directly.

### Load `RECEPTOR_CONFIG` once per hook invocation

`RECEPTOR_CONFIG.load()` copies 232 bytes onto a 512-byte BPF stack. Load it
once at the entry point, pass `&cfg` into helper functions, and keep other
stack structs small. Always choose the `kread` reader from `FieldLoc`; any
field with `bit_size != 0` must use `read_bits`.

### Keep `--disable-expand-memcpy-in-order` in Cargo config

`bpf/.cargo/config.toml` passes `-C link-arg=--disable-expand-memcpy-in-order`
to `bpf-linker`. Without it, LLVM stops inlining `memset`, turning zeroed stack
structs into calls to a global `memset` function that the verifier rejects
(`Caller passes invalid args into func#1 ('memset')`). With the flag enabled,
the objects emit zero BPF-to-BPF calls.

### Pass only verifier-tracked socket pointers to `bpf_sk_storage_get`

`bpf_sk_storage_get` requires a pointer the verifier already knows is a valid
`struct sock *`, which in practice means the hook's own `sk` argument. See
`sock_ctx` in `sensors/common.rs`.

### Keep panic paths unreachable

The panic handler calls `unreachable_unchecked`, so no panic path may survive
optimization into the verifier. Functions in `receptord-logic` are marked
`#[inline(always)]` and index only fixed-size arrays at constant offsets.

### Look up flow map entries before inserting

`get_or_insert` in `sensors/common.rs` looks up a key first and inserts with
`BPF_NOEXIST` only on a miss. Inserting unconditionally would take LRU locks on
every packet and could evict another live flow on a full map only to fail with
`EEXIST`.

### Cross-architecture `bpf_target_arch`

The canonical build passes `--cfg bpf_target_arch="aarch64"`, yet the resulting
object runs on both arm64 and x86_64. That works only because `tp_btf`,
`fentry`, and `fexit` read arguments from an architecture-independent context
array. Kprobes depend on `pt_regs` and would require per-architecture builds;
the program whitelist rejects kprobes regardless.

## The program whitelist

`abi.CheckWhitelist` (`internal/abi/check.go`) runs in `bpfload.ParseSpec` and
again in `InstantiateWith` before any syscall reaches the kernel. It rejects:

- Any program type other than `Tracing` or `TracePoint`.
- Any `Tracing` attach type other than `fentry`, `fexit`, or `tp_btf` (blocking
  `fmod_ret` and iterators).
- Any kfunc call.
- Mutating or softirq-unsafe helpers: `bpf_override_return`, `bpf_send_signal`,
  `bpf_probe_write_user`, `bpf_setsockopt`, `bpf_sock_ops_cb_flags_set`,
  `bpf_get_current_cgroup_id`, `bpf_get_current_ancestor_cgroup_id`,
  `bpf_skb_cgroup_id`, and `bpf_skb_ancestor_cgroup_id`.

`TestCheckWhitelistAcceptsEmbedded` runs this check against the committed
objects during `make test`.

## ABI layout rules

Every struct shared across the kernel/userspace boundary is defined twice:
`#[repr(C)]` in `bpf/receptord-ebpf/src/abi.rs` or `layout.rs`, and the Go
mirror in `internal/abi/abi.go` or `layout.go`.

Both sides must declare identical field order, sizes, and byte offsets with no
implicit padding. Explicit padding fields are named `_pad` in Rust and `Pad` in
Go, and are always zero. The Rust crate verifies total size and every field
offset at compile time with `assert_layout!`, failing the build with the
offending field name on drift. Go verifies the same offsets in `TestLayouts`
(`internal/abi/abi_test.go`), including checking that `binary.Size` matches
`unsafe.Sizeof`. Before loading into the kernel, `abi.CheckMapSizes` verifies
that the ELF contains every expected map with the right type and Go-derived key
and value sizes.

Size and offset assertions alone cannot catch two adjacent same-size fields
swapped in one language (such as `SrttMinUs` and `SrttMaxUs`, or `SkErr` and
`SkAckBacklog`). To catch swaps, `TestGoFieldsMatchBTF`
(`internal/abi/btf_layout_test.go`) walks the Rust BTF embedded in the
committed objects for map keys, map values, `RECEPTOR_CONFIG`, and `GATE_OBS`,
and checks every field name and byte offset in order against Go. Rust names map
to Go names by dropping any leading underscore, capitalizing each word, and
uppercasing the initialisms `id` to `ID` and `ip` to `IP` (so `cgroup_id`
becomes `CgroupID`, `remote_ip` becomes `RemoteIP`, `kn_id` becomes `KnID`, and
`_pad` becomes `Pad`).

All struct layouts are documented in
[BPF maps and ABI](../reference/bpf-maps-and-abi.md).

## Adding a field to `KernelLayout`

`KernelLayout` holds 28 `FieldLoc` values in a fixed order that is part of the
binary contract. Adding a field touches six places:

1. In `bpf/receptord-ebpf/src/layout.rs`, add the `FieldLoc` member inside its
   root-type group and update `assert_layout!` for both `KernelLayout` and
   `ReceptorConfig` (every following offset shifts by 8 bytes).
2. In `internal/abi/layout.go`, add the matching Go field at the same position
   using the naming rule `TestGoFieldsMatchBTF` expects, and update size
   comments.
3. In `internal/kernlayout/resolve.go`, append or insert the `fieldRef` (root
   struct and dotted member path) at the matching index in `fieldRefs`.
4. Update the expected sizes and offsets in `internal/abi/abi_test.go`, and add
   the field to the synthetic BTF in `TestResolveAllFields`
   (`internal/kernlayout/resolve_test.go`).
5. Read the field in a sensor via `cfg.layout.<field>` and the matching `kread`
   reader.
6. Rebuild and verify with `make ebpf`, `make test`, `make test-priv`, and
   `make matrix` across kernels 5.15, 6.1, and 6.8.

Because `agent.Run` treats any missing field as fatal, every field in
`KernelLayout` must exist on all supported kernels. Supporting an optional
field would require changing `agent.Run` to tolerate partial resolution.

## Adding a sensor

1. Add the program under `bpf/receptord-ebpf/src/sensors/` (register any new
   file in `sensors/mod.rs`). Reuse helpers in `sensors/common.rs`
   (`owner_cgroup`, `flow_key_from_sk`, `direction_for_unobserved`,
   `flow_metrics_mut`, `sock_ctx`, `sock_ctx_delete`, `emit_event`) and keep
   pure logic in `receptord-logic` with host tests in `src/tests.rs`.
2. Stick to `tp_btf`, `fentry`, or `fexit` and avoid forbidden helpers so
   `abi.CheckWhitelist` passes.
3. Keep the function name to 15 characters or fewer. If the program uses
   `fentry` or `fexit` (which arm64 kernels below 6.4 cannot attach), make sure
   its name starts with a prefix in `agent.OptionalPrefixes` (`udp_`,
   `tcp_v4_`, `tcp_v6_`, `tcp_sendmsg`, or `tcp_conn_`, or add a new prefix).
   Add the new program name to the `want` list in `TestProductionProgramSet`
   (`internal/agent/programs_test.go`).
4. Add any new kernel fields to `KernelLayout` and any new map definitions to
   `mapInventory` in `internal/abi/check.go`.
5. Update `PROG_RE` (and `MAP_RE` for a new map) in `scripts/e2e-k3d.sh`, and
   `PROG_RE` in `scripts/bench-k3d.sh`, so cluster cleanup and benchmark checks
   count the new objects.
6. Add a privileged test under `internal/sensors/` that exercises real sockets
   and asserts drained flows or events. If you add a new package with
   privileged tests, include it in `pkgs` in `scripts/matrix.sh`.
7. Run `make ebpf`, `make test`, `make test-priv`, and `make matrix`.
