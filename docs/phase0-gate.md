# Phase-0 gate report (docs/SRS.md §5.4)

Date: 2026-12-25. Produced by `make matrix` (`scripts/matrix.sh`) on the
objects in `internal/bpfobj` committed with this report.

## Summary

- **Read mechanism adopted: userspace offset injection.** The Rust/aya
  toolchain emits no CO-RE relocations (`CoreRelocCount = 0`), so native CO-RE
  is not an option. Go resolves each field from `/sys/kernel/btf/vmlinux`
  (`internal/kernlayout`), writes it into the `RECEPTOR_CONFIG` `.rodata`
  global, and the programs read `bpf_probe_read_kernel(base + offset)`
  (`kread.rs`). This works on every kernel tested. Offsets really differ
  between kernels (for example `sk_cgrp_data.cgroup` is at 688 on 5.15 and 648
  on 6.1 and 6.8), so a fixed layout would be wrong.
- **§5.4 step 1: PASS on x86_64, FAIL on arm64 below 6.4.** The object loads
  on every kernel: the verifier accepts all three programs and the kernel
  creates every map. But `fentry`/`fexit` programs on kernel functions cannot
  attach on arm64 6.1 or arm64 5.15 (`create raw tracepoint: not supported`).
  This is a kernel limitation, not a toolchain one. `tp_btf` attaches
  everywhere.
- **§5.4 step 2: PASS for every field the probes read, on every kernel where
  the probe attaches.** The fields come from `sock_common`, `sock`,
  `sock_cgroup_data`, `cgroup`, `kernfs_node`, `tcp_sock` and `msghdr`. On
  arm64 6.1 only the `tp_btf` reads could be observed. `sk_buff` fields
  resolve on every kernel, but no gate probe reads them yet (see Open items).
- **SRS amendment needed:** an arm64 kernel floor of 6.4 for NFR-6 and AC-1
  (see below).

## Results

Kernels:

| Target | Kernel | Arch | VM | Role |
| --- | --- | --- | --- | --- |
| colima | 6.8.0-39-generic | arm64 | Colima, via the dev container | required (6.6+ row) |
| ubuntu-2204-x86_64 | 5.15.0-194-generic | x86_64 | Lima, QEMU TCG (emulated) | required (5.15 row) |
| debian-12-arm64 | 6.1.0-53-cloud-arm64 | arm64 | Lima, vz | required (6.1 row) |
| ubuntu-2204-arm64 | 5.15.0-194-generic | arm64 | Lima, vz | informational |
| debian-12-x86_64 | 6.1.0-53-cloud-amd64 | x86_64 | Lima, QEMU TCG (emulated) | informational, added to cover 6.1 reads that arm64 6.1 cannot attach |

On every Lima VM `/sys/kernel/btf/vmlinux` exists and `/sys/fs/cgroup` is
cgroup2 (`env:` rows of the matrix). Ubuntu 22.04 and Debian 12 both mount
the unified hierarchy by default.

Privileged tests. Each binary also runs its package's unit tests, which pass
everywhere and are counted in the totals below.

| Test | colima 6.8 arm64 | ubuntu 5.15 x86_64 | debian 6.1 arm64 | ubuntu 5.15 arm64 (info) | debian 6.1 x86_64 (info) |
| --- | --- | --- | --- | --- | --- |
| gate.TestGateFieldReads | PASS | PASS | FAIL (1) | FAIL (1) | PASS |
| bpfload.TestInstantiateAndCloseLeavesNoPrograms | PASS | PASS | FAIL (1) | FAIL (1) | PASS |
| bpfload.TestInstantiateLoadsMapsOnlyObject | PASS | PASS | PASS | PASS | PASS |
| bpfload.TestInstantiateRollsBackOnBadAttachTarget | PASS | PASS | PASS | PASS | PASS |
| bpfload.TestInstantiateRollsBackOnAttachFailure | PASS | PASS | FAIL (2) | FAIL (2) | PASS |
| kernlayout.TestResolveRunningKernel | PASS | PASS | PASS | PASS | PASS |
| all rows (`passed/total`) | 37/37 | 39/39 | 36/39 | 36/39 | 39/39 |

(1) `attach program gate_tcp_sendmsg: create raw tracepoint: not supported`.
`Instantiate` attaches the programs in name order. `gate_set_state` (tp_btf)
attaches. The first fexit program then fails with `ENOTSUPP` (524) from the
kernel, and `Instantiate` rolls back. The load itself succeeds: the
verifier accepted all three programs.

(2) `error "attach program gate_tcp_sendmsg: create raw tracepoint: not
supported" does not name program gate_udp_sendmsg`. The test injects a
failure on the last attach, but the real attach fails first, for the same
reason as (1).

Cause: attaching `fentry`/`fexit` to a kernel function needs ftrace direct
calls. The arm64 kernels lack them: the configs of both arm64 VMs have no
`CONFIG_HAVE_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, while Ubuntu 5.15 x86_64 has
`CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y`. Upstream, arm64 got the BPF
trampoline in 6.0 and direct-call support in 6.4. The matrix shows only the
two ends: 6.1 fails and 6.8 passes. I did not test a 6.4 kernel.

Diagnostic on the failing arm64 rows. This was a temporary test, not
committed: it loaded the gate object without the two trampoline programs and
ran the `gate_set_state` half of `TestGateFieldReads`. It passed on arm64 6.1
and arm64 5.15: cgroup id, family, dport, num and daddr4 were correct, and
`userlocks` was `0` for an unbound client and `12` for a bound one. So the
`sock_common`, `sock_cgroup_data`, `cgroup` and `kernfs_node` reads, and the
`sk_userlocks` bitfield read, are correct on the arm64 kernels too. Only the
trampoline attach fails.

What `TestGateFieldReads` observed:

| | colima 6.8 arm64 | ubuntu 5.15 x86_64 | debian 6.1 x86_64 |
| --- | --- | --- | --- |
| cgroup id (= inode of own cgroup dir), all 3 slots | 40593 = 40593 | 3502 = 3502 | 2441 = 2441 |
| set_state: family / daddr4 | 2 / 127.0.0.1 | 2 / 127.0.0.1 | 2 / 127.0.0.1 |
| set_state: num = client port; userlocks unbound / bound | yes; 0 / 12 | yes; 0 / 12 | yes; 0 / 12 |
| tcp_sendmsg: srtt_us (>>3) / bytes_acked / segs_out | 37 / 2049 / 4 | 293 / 2049 / 4 | 901 / 2049 / 4 |
| tcp_sendmsg: snd_wnd / rcv_wnd | 33280 / 33280 | 64384 / 65536 | 64384 / 65536 |
| udp_sendmsg: dport / daddr4 / family | Q / 127.0.0.1 / 2 | Q / 127.0.0.1 / 2 | Q / 127.0.0.1 / 2 |
| FLOW_STATS_0 key, ring buffer event (48 B, kind 5), SOCK_CTX by fd | all present | all present | all present |

`bytes_acked = 2049` is the SYN plus both 1 KiB writes. A loopback ACK
arrives before `tcp_sendmsg` returns. A userlocks value of 12 is
`SOCK_BINDPORT_LOCK | SOCK_BINDADDR_LOCK`.

Resolved layouts (`offset (size)`, bitfields `offset:shift+width`), from
`TestResolveRunningKernel`:

| Field | 5.15 x86_64 | 5.15 arm64 | 6.1 x86_64 | 6.1 arm64 | 6.8 arm64 |
| --- | --- | --- | --- | --- | --- |
| sk_cgroup | 688 (8) | 688 (8) | 648 (8) | 648 (8) | 648 (8) |
| sk_userlocks | 544:4+4b | 544:4+4b | 512:4+4b | 512:4+4b | 512:4+4b |
| sk_protocol | 548 (2) | 548 (2) | 516 (2) | 516 (2) | 516 (2) |
| cgroup_kn / kn_id | 248 / 104 | 248 / 104 | 248 / 104 | 248 / 104 | 248 / 104 |
| tp_srtt_us | 1632 | 1632 | 1632 | 1632 | 1672 |
| tp_bytes_acked | 1456 | 1456 | 1456 | 1456 | 1784 |
| tp_segs_out | 1440 | 1440 | 1440 | 1440 | 1536 |
| tp_snd_wnd / tp_rcv_wnd | 1532 / 1808 | 1532 / 1808 | 1532 / 1808 | 1532 / 1808 | 1428 / 1696 |
| icsk_accept_qlen | 1012 | 1012 | 1004 | 1004 | 988 |
| skb_head / network_header / transport_header | 192 / 180 / 178 | 192 / 180 / 178 | 200 / 184 / 182 | 200 / 184 / 182 | 200 / 184 / 182 |
| sock_common fields, msg_name/msg_namelen, skb_sk | same on all kernels | | | | |

All 28 fields resolve (`present = 1`) on every kernel. Two facts settle
questions left open by Task 5:

- `sk_protocol` is a plain `u16` on 5.15, 6.1 and 6.8, not a bitfield.
- `sock_cgroup_data` on 5.15 already has the unpacked `cgroup` pointer.

`sk_userlocks` is a 4-bit bitfield on all five kernels.

## Toolchain facts

| Item | Value |
| --- | --- |
| Rust | `nightly-2026-12-24` (pinned in `bpf/rust-toolchain.toml`), target `bpfel-unknown-none`, `build-std = ["core"]` |
| aya-ebpf | 0.3.0 |
| bpf-linker | 0.13.0, flags `--btf` and `--disable-expand-memcpy-in-order` |
| cilium/ebpf | v0.22.0 |
| Go | 1.26.11 |
| `CoreRelocCount` | `receptord.bpf.o` 0; `receptord-gate.bpf.o` 0 (both have `.BTF.ext`, with `core_relo_len = 0`) |
| `RECEPTOR_CONFIG` | works as `.rodata`. cilium/ebpf rewrites it before load, and the value read back after load matches. No map fallback was needed. |
| `SOCK_CTX` BTF | no injected BTF needed. The kernel creates the `SK_STORAGE` map from the ELF's own key/value BTF on every kernel. |
| Maps | aya-ebpf 0.3.0 `#[btf_map]` definitions are parsed as-is by cilium/ebpf v0.22.0. The non-gate object keeps all 8 §5.1 maps (`TestInstantiateLoadsMapsOnlyObject` passes everywhere). |
| Target arch | the objects are built with aya `bpf_target_arch = "aarch64"` (aya-build derives it from the arm64 build host). The same objects run on the x86_64 rows and pass. This is safe because fentry, fexit and tp_btf arguments come from the arch-independent BTF context array. Any future `pt_regs` code (kprobes) would need `AYA_BPF_TARGET_ARCH` or one object per arch. |

Why `--disable-expand-memcpy-in-order`: by default bpf-linker passes
`-bpf-expand-memcpy-in-order` to LLVM, which also stops LLVM from expanding
`memset` inline. Every zero-filled stack struct then became a call to the
global `memset` that bpf-linker exports, and the verifier rejected that
call (`Caller passes invalid args into func#1 ('memset')`). With the flag,
memset and memcpy are expanded inline, and the objects contain no bpf-to-bpf
calls.

Verifier notes for later kernel work:

- Never copy or `black_box` a whole `Result` from `kread`. Doing so left
  uninitialised bytes in the Err payload and was rejected (`R2 !read_ok`).
  Consume each result with `if let Ok`, `match` or `unwrap_or`.
- Load `RECEPTOR_CONFIG` once per invocation: the load copies 224 bytes to
  the stack.
- Choose the reader from the field's `FieldLoc`. `read_bits` handles
  `sk_userlocks` both as a bitfield and as a plain `u8`.

## Verdict

| §5.4 step | Result |
| --- | --- |
| 1. One map of each §5.1 type and one program of each §7 attach type load via cilium/ebpf | **Load: PASS** on all kernels (5.15, 6.1, 6.8; both arches). **Attach: PASS** on x86_64 5.15 and 6.1, and on arm64 6.8. **FAIL** on arm64 6.1 and 5.15 for `fentry`/`fexit` (kernel limitation, see (1)). |
| 2. Field reads of `sock_common`, `tcp_sock`, `sock_cgroup_data`, `kernfs_node`, `msghdr`, `sk_buff` return correct values | **PASS** for `sock_common`, `sock`, `sock_cgroup_data`, `cgroup`, `kernfs_node`, `tcp_sock` and `msghdr` on 5.15, 6.1 and 6.8 (x86_64 5.15 and 6.1, arm64 6.8; `tp_btf` reads also on arm64 5.15 and 6.1). **Not verified for `sk_buff`**: the offsets resolve on every kernel, but no probe reads them yet. |
| Read mechanism | **Userspace offset injection** (the §5.4 fallback). Native CO-RE is absent from the Rust toolchain. Re-scoping to C/libbpf is **not** needed: step 1's toolchain question (aya objects through cilium/ebpf) passed. |

## Proposed SRS amendments

Not applied; `docs/SRS.md` is unchanged.

1. **NFR-6, arm64 kernel floor.** Change "Requires Linux Kernel `>= 5.15`" to
   "`>= 5.15` on x86_64 and `>= 6.4` on arm64. On arm64, `fentry`/`fexit` on
   kernel functions need `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, which
   arm64 gained in 6.4." Measured: arm64 6.1 and 5.15 fail with `ENOTSUPP`,
   arm64 6.8 passes.
2. **AC-1 and §5.4 kernel list.** Make it per arch: x86_64 `5.15`, `6.1`,
   `6.6+`; arm64 `6.6+` (the first LTS at or above 6.4). The Phase-0 matrix
   then has an arm64 6.6+ row (6.8 here) in place of arm64 6.1. Keep an x86_64
   6.1 row; this report used Debian 12 x86_64 for it.
3. **Startup error (FR-4 or NFR-6).** When a required hook fails to attach
   with `ENOTSUPP` on arm64, `receptord` should fail with a message naming the
   kernel floor, not a bare attach error. The alternative, loading without
   the fentry/fexit sensors on old arm64 kernels, would silently drop FR-1
   volume and UDP accounting. That is a product decision.
4. **§5.4 step 2, `sk_buff`.** State that the `sk_buff` reads (`head`,
   `network_header`, `transport_header`, `sk`) are verified by the
   `kfree_skb` and `skb_consume_udp` sensor tests. Alternatively, add an
   `sk_buff` gate probe before those sensors land.
5. **§5.4 fallback wording.** Record that the fallback was adopted on
   measurement (`CoreRelocCount = 0` for both objects), so later sections can
   say "kernel reads use injected offsets" without hedging on CO-RE.

Not an amendment, but a fallback the SRS would have to allow if the arm64
floor is not acceptable: on arm64 below 6.4, replace the fentry/fexit hooks
with kprobes. NFR-1 forbids that today (kprobes are not on the whitelist),
and kprobes would need per-arch `pt_regs` code.

## Open items

- `sk_buff` field reads are unverified (amendment 4).
- No arm64 6.4 kernel was tested. The 6.4 floor comes from upstream history,
  checked only at 6.1 (fails) and 6.8 (passes).
- The x86_64 rows run under QEMU TCG emulation, not on hardware. Verifier and
  JIT behaviour is the same, but timings such as `srtt_us` are not
  representative.

## Reproducing

```
make matrix                                   # colima + the two required Lima VMs
MATRIX_INFO_VMS="ubuntu-2204-arm64 debian-12-x86_64" make matrix
```

The Lima VMs are defined in `deploy/matrix/*.yaml`. The first run creates
them, and the script stops any VM it started. Per-binary logs are written to
`.matrix/logs`. The emulated x86_64 VMs take about 2 minutes to boot on an M-series host.
