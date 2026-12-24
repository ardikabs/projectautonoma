# Phase-0 Toolchain Gate & Foundations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove the Rust (`aya-ebpf`) → Go (`cilium/ebpf`) toolchain against SRS §5.4 on Linux 5.15, 6.1 and 6.8, and lay the shared foundations every later plan builds on: dev container, wire contract, binary ABI, map inventory, kernel-layout resolver, and loader.

**Architecture:** A single Rust crate `bpf/receptord-ebpf` declares the §5.1 maps and, behind cargo feature `gate`, a few `gate_*` probe programs that read kernel struct fields through **userspace-injected offsets** (the §5.4 fallback, adopted up front because it is portable by construction; native CO-RE is measured, not relied on). Go resolves the offsets from `/sys/kernel/btf/vmlinux`, injects them into the `RECEPTOR_CONFIG` `.rodata` global, loads the ELF, and attaches via `bpf_link`. Privileged Go tests run inside a dev container on the Colima VM (6.8) and inside Lima VMs (5.15 x86_64, 6.1 arm64).

**Tech Stack:** Go 1.26.11, `github.com/cilium/ebpf` (latest release at task time), Rust nightly + `aya-ebpf` + `bpf-linker`, `protoc` + `protoc-gen-go` + `protoc-gen-go-grpc`, Docker (Colima), Lima.

**Spec:** `docs/SRS.md` (revision `r2`). This plan implements §5 (ABI, maps, §5.4 gate), §6 (wire contract), the `NFR-1` ELF whitelist check, the `NFR-3` detach behaviour, and the `AC-1` load matrix. All sensor logic (§7) is out of scope here.

### Roadmap (later plans, written after this gate's verdict)

| Plan | Scope | Depends on |
| ----- | ----- | ----- |
| 2 — Kernel sensors | §7 hook matrix, `SOCK_CTX` rules, epoch writes, rate limiter, `DROP_REASON_FILTER` | This gate's verdict |
| 3 — Userspace collector | Epoch harvester (§5.3), ringbuf consumer, cgroup resolver (`FR-3.1`), resource reader (`FR-3.2`), timeline (`FR-3.3`), feature probe | Plan 1 ABI/loader |
| 4 — Transport | Batch assembly + splitting (`FR-4.1`), ring queue (`NFR-2`), mTLS gRPC client, directives & filters (`FR-4.2`), diag socket (`FR-4.3`) | Plan 1 proto |
| 5 — Acceptance | `AC-2`..`AC-5` harness, fake `nucleusd`, benchmarks | Plans 2–4 |

## Global Constraints

- Go module path: `github.com/ardikabs/projectautonoma`; Go `1.26.11` (from `go.mod`).
- Proto `go_package`: `github.com/ardikabs/projectautonoma/api/autonoma/v1;autonomav1`. The SRS value `github.com/your-org/...` is a placeholder; this is the only permitted deviation from §6 text.
- Struct sizes (bytes, no implicit padding): `FlowKey` 32, `FlowMetrics` 72, `SockCtx` 64, `PrecursorEvent` 48, `RateLimitState` 16, `ReceptorCounters` 32. Field offsets exactly as SRS §5.2.
- Map symbols and types exactly as SRS §5.1: `FLOW_STATS_0`, `FLOW_STATS_1` (`LRU_PERCPU_HASH`, 32,768), `FLOW_EPOCH` (`ARRAY`, 1), `SOCK_CTX` (`SK_STORAGE`, `BPF_F_NO_PREALLOC`), `PRECURSOR_EVENTS` (`RINGBUF`, 512 KiB = 524288), `PRECURSOR_RATELIMIT` (`PERCPU_ARRAY`, 1), `DROP_REASON_FILTER` (`HASH` u32→u8, 512), `RECEPTOR_TELEMETRY` (`PERCPU_ARRAY`, 1).
- Allowed program types: `BPF_PROG_TYPE_TRACING` (`fentry`, `fexit`, `tp_btf`) and `BPF_PROG_TYPE_TRACEPOINT` only. Forbidden helpers: `bpf_override_return` (58), `bpf_send_signal` (109), `bpf_probe_write_user` (36), `bpf_setsockopt` (49), `bpf_sock_ops_cb_flags_set` (59).
- Never call `bpf_get_current_cgroup_id()` in kernel code (`NFR-5`).
- Links are file-descriptor backed; nothing is pinned to `bpffs` (`NFR-3`).
- Built BPF objects are committed: `internal/bpfobj/receptord.bpf.o` and `internal/bpfobj/receptord-gate.bpf.o`, so Go builds and tests need no Rust toolchain.
- Tests that need root or BPF use build tag `privileged` and call `t.Skip` when `os.Geteuid() != 0`.
- Host is macOS arm64. Rust and BPF builds and all privileged tests run in the dev container (`make` targets below); never install toolchains on the host.
- One commit per task minimum, conventional-commit messages; never push.

## Review Focus

1. **A kernel lacks or renames a struct member** (for example a field present on 6.8 but not on 5.15) → `kernlayout.Resolve` returns an error naming the full path (e.g. `sock.sk_cgrp_data.cgroup`), never a zero offset. Test in Task 5.
2. **Bitfield members** (`sock.sk_userlocks` is a 4-bit bitfield on some kernels and a plain `u8` on others) → both resolve, and the BPF read returns the same logical value. Test in Task 5 (synthetic BTF) and Task 6 (observed `SOCK_BINDPORT_LOCK` on a real socket).
3. **ELF map key/value size disagrees with `internal/abi`** → loading stops before any kernel call, with an error naming the map. Test in Task 4.
4. **Partial load failure** (e.g. `fentry` unsupported on arm64 kernels older than 6.0) → nothing is left behind in the kernel (no `gate_*` programs remain) and the error names the program. Test in Task 4.
5. **Missing capabilities** → the error says `CAP_BPF and CAP_PERFMON required` instead of a bare `operation not permitted`. Test in Task 4.

---

### Task 1: Dev container, repository skeleton, and empty BPF crate build

**Files:**
- Create: `deploy/dev/Dockerfile`, `Makefile`, `.gitignore`
- Create: `bpf/Cargo.toml` (workspace), `bpf/rust-toolchain.toml`, `bpf/.cargo/config.toml`
- Create: `bpf/receptord-ebpf/Cargo.toml`, `bpf/receptord-ebpf/src/main.rs`
- Create: `internal/bpfobj/embed.go`, `internal/bpfobj/embed_test.go`
- Create: `internal/bpfobj/receptord.bpf.o`, `internal/bpfobj/receptord-gate.bpf.o` (build outputs, committed)

**Interfaces:**
- Produces: `bpfobj.Receptord() []byte`, `bpfobj.Gate() []byte` (embedded ELF bytes).
- Produces `make` targets used by every later task: `dev-image`, `ebpf` (writes both `.o` files), `proto`, `test` (unprivileged `go test ./...` in container), `test-priv` (`go test -tags privileged ./...` in a `--privileged --cgroupns=host` container with `/sys/kernel/btf` and `/sys/fs/cgroup` visible), `shell`.

- [ ] **Step 1:** Write `deploy/dev/Dockerfile` on `ubuntu:24.04` with: Go `1.26.11` (official tarball for `$TARGETARCH`), rustup with the current nightly plus `rust-src`, `bpf-linker` installed per its README for that nightly, `clang`/`llvm`, `protobuf-compiler`, `protoc-gen-go` and `protoc-gen-go-grpc` (via `go install …@latest`), and a static `bpftool` from the libbpf/bpftool GitHub releases. Pin the nightly date you got in `bpf/rust-toolchain.toml` and record it in the report.
- [ ] **Step 2:** Configure `bpf/.cargo/config.toml`: target `bpfel-unknown-none`, `build-std = ["core"]`, linker `bpf-linker`, rustflags `-C debuginfo=2 -C link-arg=--btf`. The crate has a `gate` feature (empty for now), `#![no_std]`, `#![no_main]`, and a panic handler.
- [ ] **Step 3:** `make ebpf` builds the crate twice (without and with `--features gate`) and copies the outputs to `internal/bpfobj/receptord.bpf.o` and `internal/bpfobj/receptord-gate.bpf.o`.
- [ ] **Step 4: Write the failing test** `internal/bpfobj/embed_test.go`:

```go
func TestEmbeddedObjectsAreBPFELF(t *testing.T) {
	for name, b := range map[string][]byte{"receptord": Receptord(), "gate": Gate()} {
		f, err := elf.NewFile(bytes.NewReader(b))
		if err != nil { t.Fatalf("%s: %v", name, err) }
		if f.Machine != elf.EM_BPF { t.Fatalf("%s: machine %v, want EM_BPF", name, f.Machine) }
		if f.Section(".BTF") == nil { t.Fatalf("%s: missing .BTF section", name) }
	}
}
```

- [ ] **Step 5:** Implement `internal/bpfobj/embed.go` with `//go:embed` of both files. Run `make dev-image ebpf test`. Expected: PASS. If `.BTF` is missing, fix the linker flags; do not weaken the test.
- [ ] **Step 6: Commit** — `chore: dev container, bpf crate skeleton, embedded objects`.

---

### Task 2: Wire contract (`autonoma.v1`)

**Files:**
- Create: `proto/autonoma/v1/telemetry.proto` (SRS §6 verbatim except `go_package`, see Global Constraints)
- Create: `api/autonoma/v1/telemetry.pb.go`, `api/autonoma/v1/telemetry_grpc.pb.go` (generated, committed)
- Test: `api/autonoma/v1/contract_test.go`
- Modify: `go.mod`, `go.sum`, `Makefile` (`proto` target)

**Interfaces:**
- Produces: package `autonomav1` with the generated message types, `NucleusIngressClient`, and `NucleusIngressServer`.

- [ ] **Step 1: Write the failing test** `contract_test.go`, covering:
  - `NucleusDirective` reserved ranges contain exactly `[10, 30)` (via `protoreflect` `ReservedRanges()`).
  - Field numbers by name: `ReceptorTelemetryBatch.window_part=10`, `window_part_count=11`; `WorkloadSnapshot.container_id=11`; `FlowWindowRecord.connect_attempts=18`, `active_closes=19`, `connect_successes=11`, `connect_failures=12`; `CgroupResourceDelta.memory_max_events_delta=13`, `memory_oom_kill_events_delta=14`, `psi_cpu_full_delta_usec=15`, `psi_io_full_delta_usec=16`; `NucleusDirective.include_namespaces=4`, `include_cgroup_prefixes=5`, `exclude_cgroup_prefixes=6`; `ReceptorSelfHealth.active_features=9`.
  - Enum values: `SIGNAL_CONNECT_FAILURE=5`, `FEATURE_PSI_CPU_FULL=4`, `PROTOCOL_UDP=17`, `FAMILY_IPV6=10`.
  - A populated `ReceptorTelemetryBatch` (one workload, one flow, one signal) survives `proto.Marshal` → `proto.Unmarshal` with `proto.Equal`.
- [ ] **Step 2:** Run `make proto test`. Expected: FAIL (package missing).
- [ ] **Step 3:** Add the proto file, wire up the `proto` target (`protoc --go_out=. --go_opt=module=github.com/ardikabs/projectautonoma --go-grpc_out=. --go-grpc_opt=module=github.com/ardikabs/projectautonoma`), generate, and `go mod tidy`.
- [ ] **Step 4:** Run `make test`. Expected: PASS.
- [ ] **Step 5: Commit** — `feat(api): autonoma.v1 telemetry wire contract`.

---

### Task 3: Binary ABI (Rust `abi.rs` + Go `internal/abi`)

**Files:**
- Create: `bpf/receptord-ebpf/src/abi.rs`, `bpf/receptord-ebpf/src/layout.rs`
- Create: `internal/abi/abi.go`, `internal/abi/layout.go`, `internal/abi/abi_test.go`

**Interfaces:**
- Produces (Go, package `abi`): `FlowKey`, `FlowMetrics`, `SockCtx`, `PrecursorEvent`, `RateLimitState`, `ReceptorCounters` exactly per SRS §5.2 (Go field names in CamelCase, `Pad` for `_pad`); `FieldLoc`, `KernelLayout`, `ReceptorConfig`, `GateObservation` as below; constants `DirectionIngress=1`, `DirectionEgress=2`, `SignalZeroWinLocal=1` … `SignalConnectFailure=5`.
- Produces (Rust): the same structs, `#[repr(C)]`, with `const _: () = assert!(core::mem::size_of::<T>() == N);` and `core::mem::offset_of!` assertions for every field.

Plan-local ABI (not in the SRS; both languages must match byte for byte):

```rust
#[repr(C)] pub struct FieldLoc {   // 8 B
    pub offset: u32,   // byte offset from the root type's start (byte containing the first bit for bitfields)
    pub bit_shift: u8, // bitfields: bit position inside that byte (little-endian); 0 otherwise
    pub bit_size: u8,  // 0 = not a bitfield; 1..=8 = bitfield width (must not straddle a byte)
    pub size: u8,      // byte size of a non-bitfield member (1, 2, 4, 8, or 16); 1 for bitfields
    pub present: u8,   // 1 = resolved
}

#[repr(C)] pub struct KernelLayout {  // 28 × FieldLoc = 224 B, in this exact order:
    // root `sock`:  sk_family, sk_state, sk_num, sk_dport, sk_daddr, sk_v6_daddr  (paths __sk_common.skc_*)
    //               sk_cgroup (sk_cgrp_data.cgroup), sk_userlocks, sk_err, sk_ack_backlog,
    //               sk_max_ack_backlog, sk_protocol
    // root `cgroup`: cgroup_kn (kn)            root `kernfs_node`: kn_id (id)
    // root `tcp_sock`: tp_srtt_us, tp_snd_wnd, tp_rcv_wnd, tp_bytes_acked, tp_bytes_received,
    //                  tp_segs_in, tp_segs_out   (members srtt_us, snd_wnd, rcv_wnd, bytes_acked, …)
    // root `inet_connection_sock`: icsk_accept_qlen (icsk_accept_queue.qlen)
    // root `msghdr`: msg_name, msg_namelen
    // root `sk_buff`: skb_head (head), skb_network_header, skb_transport_header, skb_sk (sk)
}

#[repr(C)] pub struct ReceptorConfig { pub layout: KernelLayout } // 224 B; the `.rodata` global RECEPTOR_CONFIG

#[repr(C)] pub struct GateObservation {  // 64 B, used only by `gate` programs
    pub cgroup_id: u64,      // 0..8
    pub bytes_acked: u64,    // 8..16
    pub daddr6: [u8; 16],    // 16..32
    pub daddr4: u32,         // 32..36  network byte order, as stored by the kernel
    pub srtt_us: u32,        // 36..40  already >> 3
    pub segs_out: u32,       // 40..44
    pub snd_wnd: u32,        // 44..48
    pub rcv_wnd: u32,        // 48..52
    pub family: u16,         // 52..54
    pub num: u16,            // 54..56  host order
    pub dport: u16,          // 56..58  host order
    pub userlocks: u8,       // 58..59
    pub hits: u8,            // 59..60  saturating write count
    pub _pad: u32,           // 60..64
}
```

- [ ] **Step 1: Write the failing test** `internal/abi/abi_test.go`. It is table-driven over every struct above, asserting `unsafe.Sizeof` and `unsafe.Offsetof` per field against SRS §5.2 and the plan-local table (e.g. `FlowMetrics.ConnectAttempts` at 56, `SockCtx.Flags` at 56, `PrecursorEvent.SignalKind` at 42, `KernelLayout` size 224, `FieldLoc` size 8).
- [ ] **Step 2:** Run `make test`. Expected: FAIL (types undefined).
- [ ] **Step 3:** Implement the Go types, then the Rust `abi.rs` / `layout.rs` with compile-time assertions. Rebuild with `make ebpf`; a wrong Rust layout must fail the build.
- [ ] **Step 4:** Run `make ebpf test`. Expected: PASS, and the Rust build succeeds.
- [ ] **Step 5: Commit** — `feat(abi): shared kernel/userspace binary ABI with layout assertions`.

---

### Task 4: Map inventory, loader, ELF validation, and safe teardown

**Files:**
- Create: `bpf/receptord-ebpf/src/maps.rs` (all §5.1 maps plus the `RECEPTOR_CONFIG` global)
- Create: `internal/abi/check.go`, `internal/abi/check_test.go`
- Create: `internal/bpfload/load.go`, `internal/bpfload/load_test.go` (unprivileged), `internal/bpfload/load_priv_test.go` (`privileged`)

**Interfaces:**
- Consumes: `bpfobj.*`, `abi.*`.
- Produces:
  - `abi.CheckMapSizes(spec *ebpf.CollectionSpec) error`
  - `abi.CheckWhitelist(spec *ebpf.CollectionSpec) error`
  - `bpfload.ParseSpec(obj []byte) (*ebpf.CollectionSpec, error)`, which runs both checks
  - `bpfload.Instantiate(spec *ebpf.CollectionSpec, cfg abi.ReceptorConfig) (*Objects, error)`
  - `type Objects struct { Collection *ebpf.Collection; Links []link.Link }` with `func (o *Objects) Close() error`
  - `bpfload.ErrMissingCaps` (wrapped when the kernel returns `EPERM`)

Rules for this task:

- **Map sizes.** `CheckMapSizes` compares `KeySize`/`ValueSize` for each §5.1 map (`FLOW_EPOCH` 4/4, `SOCK_CTX` 4/64, `PRECURSOR_RATELIMIT` 4/16, `DROP_REASON_FILTER` 4/1, `RECEPTOR_TELEMETRY` 4/32, flow maps 32/72; `PRECURSOR_EVENTS` checks type and `MaxEntries == 524288`). The error names the map and both sizes. A missing map is an error.
- **Whitelist.** `CheckWhitelist` rejects any program whose `Type` is not `Tracing` or `TracePoint`, and any instruction that `IsBuiltinCall()` with a forbidden helper ID (Global Constraints). The error names the program and the helper.
- **Config injection.** `Instantiate` writes `cfg` into `RECEPTOR_CONFIG` through the spec's `.rodata` variable API. If `cilium/ebpf` cannot see the variable (no `.rodata` datasec BTF), fall back to a 1-entry `ARRAY` map named `RECEPTOR_CONFIG` and record a ruling in the report. Either path must be tested.
- **SK_STORAGE BTF.** If the kernel refuses `SOCK_CTX` for missing BTF key/value types, set `spec.Maps["SOCK_CTX"].Key = &btf.Int{Size: 4, Encoding: btf.Signed}` and a 64-byte BTF struct as `Value` before load. Report which path was needed.
- **Teardown.** `Instantiate` attaches every program with `link.AttachTracing`. On any error it closes everything it created and returns an error naming the program. `Close` closes links before the collection.

- [ ] **Step 1: Write the failing tests:**
  - `check_test.go` (unprivileged): `TestCheckMapSizesAcceptsEmbedded` (both embedded objects pass); `TestCheckMapSizesNamesMismatchedMap` (mutate `spec.Maps["SOCK_CTX"].ValueSize = 60`; error contains `SOCK_CTX`, `60`, and `64`); `TestCheckWhitelistRejectsForbiddenHelper` (append `asm.FnSetsockopt.Call()` to a copied program's instructions; error contains the program name and `setsockopt`); `TestCheckWhitelistRejectsXDP` (set a program's `Type = ebpf.XDP`).
  - `load_test.go` (unprivileged): `TestWrapPermError` (wrapping `unix.EPERM` yields `errors.Is(err, ErrMissingCaps)` and the message contains `CAP_BPF and CAP_PERFMON required`).
  - `load_priv_test.go`: `TestInstantiateAndCloseLeavesNoPrograms` (load the gate object with a layout from Task 5's resolver, or a zero layout until Task 5 lands; then `Close`; iterating `ebpf.ProgramGetNextID` finds no program whose name starts with `gate_`); `TestInstantiateRollsBackOnBadAttachTarget` (set one program's `AttachTo = "receptord_no_such_fn"`; `Instantiate` fails, the error names that program, and no `gate_` programs remain).
- [ ] **Step 2:** Run `make test test-priv`. Expected: FAIL.
- [ ] **Step 3:** Declare all §5.1 maps in `maps.rs`. Under feature `gate`, add one placeholder program per attach type (`gate_fentry` on `tcp_sendmsg`, `gate_fexit` on `tcp_v4_connect`, `gate_tp_btf` on `inet_sock_set_state`). Each placeholder touches every map once (lookup, or `RingBuf` reserve+discard) so the linker keeps them. Task 6 replaces the bodies. Implement the Go side. Rebuild objects.
- [ ] **Step 4:** Run `make ebpf test test-priv`. Expected: PASS on the Colima 6.8 kernel.
- [ ] **Step 5: Commit** — `feat(bpfload): map inventory, ELF validation, loader with rollback`.

---

### Task 5: Kernel layout resolver and native CO-RE probe

**Files:**
- Create: `internal/kernlayout/resolve.go`, `internal/kernlayout/resolve_test.go`, `internal/kernlayout/resolve_priv_test.go` (`privileged`)
- Create: `internal/gate/btfext.go`, `internal/gate/btfext_test.go`
- Create: `bpf/receptord-ebpf/src/kread.rs`

**Interfaces:**
- Consumes: `abi.FieldLoc`, `abi.KernelLayout`.
- Produces:
  - `kernlayout.ResolveField(spec *btf.Spec, root string, path string) (abi.FieldLoc, error)`, e.g. `("sock", "sk_cgrp_data.cgroup")`
  - `kernlayout.Resolve(spec *btf.Spec) (abi.KernelLayout, error)`, which resolves all 28 fields in the Task 3 order
  - `gate.CoreRelocCount(obj []byte) (int, error)`: the `core_relo_len` from the `.BTF.ext` header divided by the 16-byte record size; `0` if `.BTF.ext` is absent
  - Rust `kread::{read_u8, read_u16, read_u32, read_u64, read_ptr, read_bits, read_bytes16}(base: *const u8, loc: &FieldLoc) -> Result<T, i64>` using `bpf_probe_read_kernel`, returning `Err` when `loc.present == 0`

Resolution rules:

- Look up the root with `spec.TypeByName(root, &*btf.Struct)`.
- Each path segment matches a named member first. Failing that, search recursively through **anonymous** (unnamed) struct/union members only, never into named ones. Offsets accumulate.
- A pointer, typedef, or qualifier on the final member is resolved for `size` (pointers = 8).
- For a bitfield member (`BitfieldSize > 0`): `offset = (bitOff / 8)`, `bit_shift = bitOff % 8`, `bit_size = BitfieldSize`. It is an error if `bit_shift + bit_size > 8`.
- Every error names `root.path`.

- [ ] **Step 1: Write the failing tests:**
  - `resolve_test.go` (unprivileged, synthetic `btf.Spec` built in the test from `btf.Struct` values):
    - `TestResolveNestedThroughAnonymousUnion`: `sock{ __sk_common{ <anon union>{ <anon struct>{ skc_daddr u32 @0; skc_rcv_saddr u32 @32 bits } } } }`; resolving `__sk_common.skc_rcv_saddr` gives offset 4, size 4.
    - `TestResolveBitfield`: a `u8` group with `sk_userlocks` at bitOff 4, size 4, gives `{offset: n, bit_shift: 4, bit_size: 4}`.
    - `TestResolvePlainU8Userlocks`: same name, plain `u8`, gives `bit_size: 0, size: 1`.
    - `TestResolveMissingFieldNamesPath`: the error contains `sock.sk_cgrp_data.cgroup`.
    - `TestResolveRejectsStraddlingBitfield`.
  - `resolve_priv_test.go`: `TestResolveRunningKernel` (`btf.LoadKernelSpec()`; `Resolve` succeeds; every `present == 1`; `tp_srtt_us.size == 4`; `kn_id.size == 8`).
  - `btfext_test.go`: `TestCoreRelocCountOnEmbedded` (returns without error for both objects) and `TestCoreRelocCountNoBTFExt` (an ELF without `.BTF.ext` returns 0).
- [ ] **Step 2:** Run `make test test-priv`. Expected: FAIL.
- [ ] **Step 3:** Implement the resolver, `CoreRelocCount`, and `kread.rs`. `read_bits` reads one byte and returns `(b >> bit_shift) & ((1 << bit_size) - 1)`.
- [ ] **Step 4:** Run `make ebpf test test-priv`. Expected: PASS. Record `CoreRelocCount` for both objects in the report.
- [ ] **Step 5: Commit** — `feat(kernlayout): BTF field resolver for offset injection; CO-RE probe`.

---

### Task 6: Gate probes, field-read verification, and the kernel matrix

**Files:**
- Modify: `bpf/receptord-ebpf/src/main.rs` (replace the Task 4 placeholders under feature `gate`)
- Create: `bpf/receptord-ebpf/src/gate.rs`
- Create: `internal/gate/gate_priv_test.go` (`privileged`)
- Create: `deploy/matrix/ubuntu-2204-x86_64.yaml`, `deploy/matrix/debian-12-arm64.yaml` (Lima), `scripts/matrix.sh`, `Makefile` target `matrix`
- Create: `docs/phase0-gate.md`
- Modify: `internal/bpfobj/receptord-gate.bpf.o` (rebuilt)
- Modify: `internal/abi/check.go`, `internal/abi/check_test.go` (skip `GATE_`-prefixed maps; test that one is ignored)

**Interfaces:**
- Consumes: `bpfload.ParseSpec/Instantiate`, `kernlayout.Resolve`, `abi.GateObservation`, `kread::*`.
- Gate-only maps (feature `gate`): `GATE_OBS` (`ARRAY`, u32 → `GateObservation`, 3 entries: 0 = `gate_set_state`, 1 = `gate_tcp_sendmsg`, 2 = `gate_udp_sendmsg`) and `GATE_TARGET` (`ARRAY`, u32 → u32 port, 1 entry). `CheckMapSizes` ignores maps prefixed `GATE_`.

Gate programs (each matches only `GATE_TARGET[0]`, stores into its `GATE_OBS` slot, and increments `hits`):

| Program | Attach | Match & capture |
| ----- | ----- | ----- |
| `gate_set_state` | `tp_btf/inet_sock_set_state` `(sk, oldstate, newstate)` | `newstate == 1` (ESTABLISHED), `oldstate == 2` (SYN_SENT), `dport == target`. Captures `cgroup_id` (`sk_cgroup` → `cgroup_kn` → `kn_id`), family, num, dport, daddr4, daddr6, userlocks. Also writes one `FLOW_STATS_0` entry keyed by this socket (EGRESS, `local_port = 0`), creates its `SOCK_CTX` entry with `key` filled, and outputs one `PrecursorEvent` (`signal_kind = 5`) to `PRECURSOR_EVENTS`. |
| `gate_tcp_sendmsg` | `fexit/tcp_sendmsg` `(sk, msg, size, ret)` | `dport == target`. Captures srtt (`>> 3`), bytes_acked, segs_out, snd_wnd, rcv_wnd, plus cgroup_id. |
| `gate_udp_sendmsg` | `fentry/udp_sendmsg` `(sk, msg, len)` | Reads `msg->msg_name` as `sockaddr_in` (family at 0, port at 2, addr at 4; UAPI-stable, no layout needed). If port == target, captures dport, daddr4, family, and cgroup_id. |

- [ ] **Step 1: Write the failing test** `gate_priv_test.go::TestGateFieldReads`. The test:
  - **Setup:** loads the gate object with `kernlayout.Resolve(btf.LoadKernelSpec())`.
  - **TCP:** listens on `127.0.0.1:0` (port P, set `GATE_TARGET = P`), dials it, writes 1 KiB, has the server read it, sleeps 50 ms, then writes 1 KiB again.
  - **UDP:** sets `GATE_TARGET = Q`, then sends one UDP datagram with `sendto` to `127.0.0.1:Q` from an unbound socket. Reads all three `GATE_OBS` slots.
  - **Assertions, slot 0:** `hits ≥ 1`; `cgroup_id == stat(/sys/fs/cgroup + path from /proc/self/cgroup).Ino`; `family == 2`; `dport == P`; `num` equals the client's local port; `daddr4` bytes equal `127.0.0.1`; `userlocks & 4 == 0` (`SOCK_BINDPORT_LOCK` unset on the client).
  - **Assertions, slot 1:** `srtt_us ≥ 1`; `bytes_acked ≥ 1024`; `segs_out ≥ 3`; `snd_wnd > 0`; `rcv_wnd > 0`; `cgroup_id` equals slot 0's.
  - **Assertions, slot 2:** `dport == Q`; `daddr4 == 127.0.0.1`; `family == 2`.
  - **Assertions, map plumbing:** `FLOW_STATS_0` holds a key with that `cgroup_id`, `remote_port == P`, `direction == 2`; a `ringbuf.Reader` on `PRECURSOR_EVENTS` yields one 48-byte event with `signal_kind == 5`; and `SOCK_CTX` looked up with the client connection's socket fd as key returns a value whose `key.remote_port == P`.
  - **Bitfield check:** dials P again from a client explicitly bound to `127.0.0.1:R` (a free port chosen by the test). Slot 0 now shows `num == R` and `userlocks & 4 != 0`.
  - **Teardown:** `Close` leaves no `gate_` programs.
- [ ] **Step 2:** Run `make test-priv`. Expected: FAIL.
- [ ] **Step 3:** Implement `gate.rs` and rebuild with `make ebpf`.
- [ ] **Step 4:** Run `make test-priv`. Expected: PASS on Colima 6.8 (arm64).
- [ ] **Step 5:** Implement `scripts/matrix.sh`:
  - **Build:** cross-compile the privileged test binaries with `CGO_ENABLED=0 GOOS=linux GOARCH={amd64,arm64} go test -c -tags privileged` for `./internal/gate`, `./internal/bpfload`, and `./internal/kernlayout`.
  - **Run:** start each Lima VM (`ubuntu-2204-x86_64`: `arch: x86_64`, `vmType: qemu`, Ubuntu 22.04 cloud image, kernel 5.15; `debian-12-arm64`: Debian 12, kernel 6.1), copy the binaries in, and run them with `sudo`. Also run them against the Colima VM through the dev container.
  - **Output:** print one row per (kernel, arch, test) with PASS/FAIL. `make matrix` runs it.
- [ ] **Step 6:** Run `make matrix`. Also run the arm64 binary on an arm64 5.15 kernel if a Lima Ubuntu 22.04 arm64 VM is available; this row is informational, because `fentry`/`fexit` trampolines on arm64 are believed to require Linux ≥ 6.0.
- [ ] **Step 7:** Write `docs/phase0-gate.md` with:
  - **Results:** the matrix result table.
  - **Toolchain facts:** `CoreRelocCount` values, which `RECEPTOR_CONFIG` path worked (`.rodata` or map), and whether `SOCK_CTX` needed injected BTF. Also the pinned nightly and the `aya-ebpf`, `bpf-linker`, and `cilium/ebpf` versions.
  - **Verdict:** §5.4 step 1 PASS/FAIL, step 2 PASS/FAIL, and the read mechanism adopted.
  - **SRS amendments:** a list of proposed changes the results demand (e.g. an arm64 kernel floor for `NFR-6`). Do not edit `docs/SRS.md` itself.
- [ ] **Step 8: Commit** — `feat(gate): phase-0 field-read probes, kernel matrix, gate report`.
