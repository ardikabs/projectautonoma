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
  creates every map. But on arm64 6.1 and arm64 5.15 the fexit program
  `gate_tcp_sendmsg` fails to attach (`create raw tracepoint: not
  supported`). This is a kernel limitation, not a toolchain one. `tp_btf`
  attaches everywhere. See note (1) on what this run did and did not observe
  for fentry.
- **§5.4 step 2: PARTIAL.** The read mechanism passes. Of the 28
  `KernelLayout` fields, 14 are verified (a probe reads them and the test
  checks the value), 1 is read but not asserted (`sk_v6_daddr`), and 13 are
  resolved-only. The full lists are in the Verdict. The resolved-only fields
  are assigned to the Plan 2 sensor tests on this same matrix.
- **SRS amendment needed:** an arm64 kernel floor of 6.4 for NFR-6 and AC-1
  (see below).

## Results

Kernels:

| Target | Kernel | Arch | VM | Role |
| --- | --- | --- | --- | --- |
| colima | 6.8.0-39-generic | arm64 | Colima, via the dev container | required (6.8 row; the only 6.6+ row) |
| ubuntu-2204-x86_64 | 5.15.0-194-generic | x86_64 | Lima, QEMU TCG (emulated) | required (5.15 row) |
| debian-12-x86_64 | 6.1.0-53-cloud-amd64 | x86_64 | Lima, QEMU TCG (emulated) | required (6.1 row; the only 6.1 row where all three probes attach) |
| debian-12-arm64 | 6.1.0-53-cloud-arm64 | arm64 | Lima, vz | informational, expected-fail for the trampoline tests |
| ubuntu-2204-arm64 | 5.15.0-194-generic | arm64 | Lima, vz | informational, expected-fail for the trampoline tests |

The required rows fail `make matrix` when any test on them fails. The two
arm64 Lima rows are informational: `scripts/matrix.sh` marks them `(info)` and
they never fail the run. Both are expected to fail the trampoline tests
(`gate.TestGateFieldReads`, `bpfload.TestInstantiateAndCloseLeavesNoPrograms`,
`bpfload.TestInstantiateRollsBackOnAttachFailure`; note (1), (2)) because
arm64 kernels below 6.4 lack the ftrace direct calls that fentry/fexit need.
They stay informational until the SRS decides the arm64 kernel floor
(amendment 1 below). To run all five kernels, required and informational:

```
MATRIX_INFO_VMS="debian-12-arm64 ubuntu-2204-arm64" make matrix
```

On every Lima VM `/sys/kernel/btf/vmlinux` exists and `/sys/fs/cgroup` is
cgroup2 (`env:` rows of the matrix). Ubuntu 22.04 and Debian 12 both mount
the unified hierarchy by default.

Privileged tests. Each binary also runs its package's unit tests, which pass
everywhere and are counted in the totals below.

| Test | colima 6.8 arm64 | ubuntu 5.15 x86_64 | debian 6.1 x86_64 | debian 6.1 arm64 (info) | ubuntu 5.15 arm64 (info) |
| --- | --- | --- | --- | --- | --- |
| gate.TestGateFieldReads | PASS | PASS | PASS | FAIL (1) | FAIL (1) |
| gate.TestGateSetStateOnly | PASS | PASS | PASS | PASS | PASS |
| bpfload.TestInstantiateAndCloseLeavesNoPrograms | PASS | PASS | PASS | FAIL (1) | FAIL (1) |
| bpfload.TestInstantiateLoadsMapsOnlyObject | PASS | PASS | PASS | PASS | PASS |
| bpfload.TestInstantiateRollsBackOnBadAttachTarget | PASS | PASS | PASS | PASS | PASS |
| bpfload.TestInstantiateRollsBackOnAttachFailure | PASS | PASS | PASS | FAIL (2) | FAIL (2) |
| bpfload.TestInstantiateSkipsUnsupportedOptional | PASS | PASS | PASS | n/r (3) | n/r (3) |
| bpfload.TestInstantiateUnsupportedRequiredRollsBack | PASS | PASS | PASS | n/r (3) | n/r (3) |
| bpfload.TestInstantiateOptionalOtherFailureRollsBack | PASS | PASS | PASS | n/r (3) | n/r (3) |
| kernlayout.TestResolveRunningKernel | PASS | PASS | PASS | PASS | PASS |
| sensors.TestTCPSensors | PASS | PASS | PASS | n/r (3) | n/r (3) |
| sensors.TestUDPSensors | PASS | PASS | PASS | n/r (3) | n/r (3) |
| all rows (`passed/total`) | 46/46 | 48/48 | 48/48 | 37/40 (3) | 37/40 (3) |

(1) `attach program gate_tcp_sendmsg: create raw tracepoint: not supported`.
`Instantiate` attaches the programs in name order. `gate_set_state` (tp_btf)
attaches. The fexit program `gate_tcp_sendmsg` then fails with `ENOTSUPP`
(524) from the kernel, and `Instantiate` rolls back at that first failure.
So the fentry program `gate_udp_sendmsg` is never attempted, and this run
did not observe an fentry attach failure. The conclusion that fentry fails
too rests on the kernel config and upstream history below: fentry and fexit
use the same trampoline and direct-call path. The load itself succeeds: the
verifier accepted all three programs.

(2) `error "attach program gate_tcp_sendmsg: create raw tracepoint: not
supported" does not name program gate_udp_sendmsg`. The test injects a
failure on the last attach, but the real attach fails first, for the same
reason as (1).

(3) The three required rows were rerun with `make matrix` for the MVP plan's
Task 3 (UDP sensors), which added `internal/sensors` to the matrix binaries;
their columns and totals are from that run. The two arm64 columns are from
the Phase-0 run, before the optional-group loader tests and the sensor tests
existed (n/r = not run). Both arm64 kernels are expected to fail
`sensors.TestUDPSensors`, which needs the fentry `udp_` group, the
trampoline tests of `gate` and `bpfload`, and
`agent.TestAgentEndToEndLocal/AllSensors`, which expects every sensor loaded.
`sensors.TestTCPSensors` is expected to PASS there: its fixture loads the
`udp_` group (including `udp_v6_sendmsg`) as optional, the way receptord
does, and the TCP sensors are tp_btf.

Cause: attaching `fentry`/`fexit` to a kernel function needs ftrace direct
calls. The arm64 kernels lack them: the configs of both arm64 VMs have no
`CONFIG_HAVE_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, while Ubuntu 5.15 x86_64 has
`CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y`. Upstream, arm64 got the BPF
trampoline in 6.0 and direct-call support in 6.4. The matrix shows only the
two ends: 6.1 fails and 6.8 passes. I did not test a 6.4 kernel.

`gate.TestGateSetStateOnly` covers the arm64 kernels below 6.4. It deletes
the two trampoline programs from the spec, loads `gate_set_state` alone, and
checks slot 0 for an unbound dial and then a bound-port dial. On arm64 6.1
(cgroup id 2330) and arm64 5.15 (cgroup id 4159) it found the following:

- hits went 1, then 2;
- `cgroup_id` equals the inode of the process's own cgroup directory;
- family = 2, dport = P, `num` is the client's local port, and daddr4 =
  127.0.0.1;
- userlocks was 0 for the unbound dial and 12 for the bound one.

So on those kernels the reads of `sk_family`, `sk_num`, `sk_dport`,
`sk_daddr`, `sk_cgroup`, `cgroup_kn`, `kn_id` and the `sk_userlocks`
bitfield are correct. Only the trampoline attach fails.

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
| 1. One map of each §5.1 type and one program of each §7 attach type load via cilium/ebpf | **Load: PASS** on all kernels (5.15, 6.1, 6.8; both arches). **Attach: PASS** on x86_64 5.15 and 6.1, and on arm64 6.8. **FAIL** on arm64 6.1 and 5.15: the fexit attach was observed failing (`ENOTSUPP`); fentry is inferred to fail from the kernel config and upstream history, not observed (kernel limitation, see (1)). |
| 2. Field reads of `sock_common`, `tcp_sock`, `sock_cgroup_data`, `kernfs_node`, `msghdr`, `sk_buff` return correct values | **PARTIAL.** The read mechanism passes. 14 fields are verified, 1 (`sk_v6_daddr`) is read but not asserted, and 13 are resolved-only. Details below the table. |
| Read mechanism | **Userspace offset injection** (the §5.4 fallback). Native CO-RE is absent from the Rust toolchain. Re-scoping to C/libbpf is **not** needed: step 1's toolchain question (aya objects through cilium/ebpf) passed. |

Step 2, field by field (`KernelLayout` has 28 fields):

- **Verified (14): a probe reads the field and the test checks the value.**
  - On every row where all three probes attach (x86_64 5.15, x86_64 6.1 and
    arm64 6.8): all 14, through `TestGateFieldReads`.
  - On arm64 6.1 and 5.15: only the 8 `tp_btf` fields, through
    `TestGateSetStateOnly`.

  | Probe | Fields |
  | --- | --- |
  | `tp_btf` (`gate_set_state`), 8 fields | `sk_family`, `sk_num`, `sk_dport`, `sk_daddr`, `sk_cgroup`, `sk_userlocks` (bitfield), `cgroup_kn`, `kn_id` |
  | `fexit` (`gate_tcp_sendmsg`), 5 fields | `tp_srtt_us`, `tp_snd_wnd`, `tp_rcv_wnd`, `tp_bytes_acked`, `tp_segs_out` |
  | `fentry` (`gate_udp_sendmsg`), 1 field | `msg_name` |

  So on 6.1 the `tcp_sock` and `msghdr` reads are verified only on x86_64.
- **Read but not asserted (1):** `sk_v6_daddr`. `gate_set_state` captures it
  into `daddr6`, but no test checks the value.
- **Resolved-only (13): offsets resolve on every kernel, but no probe reads
  them.**
  - `sock`: `sk_state`, `sk_err`, `sk_ack_backlog`, `sk_max_ack_backlog`,
    `sk_protocol`.
  - `tcp_sock`: `tp_bytes_received`, `tp_segs_in`.
  - `inet_connection_sock`: `icsk_accept_qlen`.
  - `msghdr`: `msg_namelen`.
  - `sk_buff`: `skb_head`, `skb_network_header`, `skb_transport_header`,
    `skb_sk`.

## Proposed SRS amendments

Not applied; `docs/SRS.md` is unchanged.

1. **NFR-6, arm64 kernel floor.** Change "Requires Linux Kernel `>= 5.15`" to
   "`>= 5.15` on x86_64 and `>= 6.4` on arm64. On arm64, `fentry`/`fexit` on
   kernel functions need `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, which
   arm64 gained in 6.4." Measured: the fexit attach fails with `ENOTSUPP` on
   arm64 6.1 and 5.15 and passes on arm64 6.8. The fentry attach was not
   observed failing; it is inferred from the kernel config and upstream
   history (note (1)).
2. **AC-1 and §5.4 kernel list.** Make it per arch: x86_64 `5.15`, `6.1`,
   `6.6+`; arm64 `6.6+` (the first LTS at or above 6.4). The x86_64 `6.6+`
   entry is unverified: no x86_64 kernel at or above 6.6 was run (see Open
   items). The Phase-0 matrix then has an arm64 6.6+ row (6.8 here) in place
   of arm64 6.1. Keep an x86_64 6.1 row; this report used Debian 12 x86_64
   for it, now a required row.
3. **Startup error (FR-4 or NFR-6).** When a required hook fails to attach
   with `ENOTSUPP` on arm64, `receptord` should fail with a message naming the
   kernel floor, not a bare attach error. The alternative, loading without
   the fentry/fexit sensors on old arm64 kernels, would silently drop FR-1
   volume and UDP accounting. That is a product decision.
4. **§5.4 step 2, completion.** State that the 13 resolved-only fields, and
   the `sk_v6_daddr` value, are verified by the Plan 2 sensor tests on this
   same kernel matrix. The fields are listed under Verdict. They include all
   four `sk_buff` fields, which the `kfree_skb` and `skb_consume_udp` sensors
   read. Step 2 becomes PASS only when those tests pass.
5. **§5.4 fallback wording.** Record that the fallback was adopted on
   measurement (`CoreRelocCount = 0` for both objects), so later sections can
   say "kernel reads use injected offsets" without hedging on CO-RE.

Not an amendment, but a fallback the SRS would have to allow if the arm64
floor is not acceptable: on arm64 below 6.4, replace the fentry/fexit hooks
with kprobes. NFR-1 forbids that today (kprobes are not on the whitelist),
and kprobes would need per-arch `pt_regs` code.

## Open items

- **The 13 resolved-only fields are assigned to the Plan 2 sensor tests**,
  run on this same matrix. `sensors.TestTCPSensors` and
  `sensors.TestUDPSensors` now verify 8 of them, and the `sk_v6_daddr`
  value, on the three required rows (colima 6.8 arm64, ubuntu 5.15 x86_64,
  debian 6.1 x86_64; see the results table, note (3)). They were not run on
  the arm64 6.1 and 5.15 rows.

  | Field | Sensor | What the test asserts |
  | --- | --- | --- |
  | `sk_protocol` | all | the key's `protocol`: 6 on the TCP keys, 17 on the UDP keys |
  | `sk_err` | `tcp_set_state` | `TestTCPSensors/ConnectRefused`: event `reason_code == 111` (`ECONNREFUSED`) |
  | `tp_bytes_received` | `tcp_probe` | `rx_bytes` of at least what the peer sent (16 KiB EGRESS, 64 KiB INGRESS), and below the 1 MiB history in `PreexistingConnection` |
  | `tp_segs_in` | `tcp_probe` | `rx_packets > 0` (a lower bound only) |
  | `msg_namelen` | `udp_sendmsg`, `udp_v6_sendmsg` (on `udpv6_sendmsg`) | exact `tx_packets` / `tx_bytes` of unconnected `sendto` (IPv4, IPv6, v4-mapped). A read below `sizeof(sockaddr_in)` (16) or `SIN6_LEN_RFC2133` (24) drops the datagram and fails the counts; the value itself is not compared |
  | `skb_head`, `skb_network_header`, `skb_transport_header` | `udp_recv` | exact `remote_ip` and `remote_port` of received replies, taken from the IPv4 and IPv6 source address and the UDP source port, including an IPv4 reply on an `AF_INET6` socket (`family == 2`) |
  | `sk_v6_daddr` | `flow_key_from_sk`, UDP connected send | `TestTCPSensors/DualStackListener` (`remote_ip == ::ffff:127.0.0.1` on an `AF_INET6` socket) and `TestUDPSensors/IPv6Connected` (`remote_ip == ::1`) |

  Still resolved-only (5), waiting for sensors that read them:
  - `sk_state`: `tcp_set_state` takes the states from the tracepoint
    arguments, not from the socket;
  - `sk_ack_backlog`, `sk_max_ack_backlog`, `icsk_accept_qlen`: the
    listen-overflow precursor;
  - `skb_sk`: the `kfree_skb` drop precursor.

  Until these pass, and the sensor tests run on the arm64 rows or the arm64
  floor is decided, §5.4 step 2 stays PARTIAL.
- No fentry attach failure was observed on arm64 below 6.4, because the
  fexit failure rolls back first (note (1)). The fentry failure is inferred.
- No x86_64 kernel at or above 6.6 was run. The only 6.6+ row is arm64 6.8
  (Ubuntu 24.04 GA), and 6.8 is not an upstream LTS kernel, while AC-1 says
  "`6.6+` LTS". So AC-1 is unproven on x86_64 6.6+ and on any LTS kernel at
  or above 6.6; amendment 2's x86_64 `6.6+` entry rests on this gap.
- No arm64 6.4 kernel was tested. The 6.4 floor comes from upstream history,
  checked only at 6.1 (fails) and 6.8 (passes).
- The x86_64 rows run under QEMU TCG emulation, not on hardware. Verifier and
  JIT behaviour is the same, but timings such as `srtt_us` are not
  representative.

## Reproducing

```
make matrix                                   # required rows: colima, ubuntu-2204-x86_64, debian-12-x86_64
MATRIX_INFO_VMS="debian-12-arm64 ubuntu-2204-arm64" make matrix   # all five kernels
```

The Lima VMs are defined in `deploy/matrix/*.yaml`. The first run creates
them, and the script stops any VM it started. Per-binary logs are written to
`.matrix/logs`. The emulated x86_64 VMs take about 2 minutes to boot on an M-series host.
