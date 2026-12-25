# Kernel compatibility

This page summarizes what `receptord` requires from the Linux kernel, the tested kernel matrix, the arm64 BPF trampoline limit, and kernel struct field verification status, based on [docs/phase0-gate.md](../../phase0-gate.md), `scripts/matrix.sh`, and the current sensor implementation.

## What receptord needs from the kernel

| Requirement | Why | What happens without it |
| --- | --- | --- |
| BTF at `/sys/kernel/btf/vmlinux` (`CONFIG_DEBUG_INFO_BTF=y`) | `kernlayout` resolves struct offsets from kernel BTF, and `tp_btf`/`fentry`/`fexit` need BTF to attach. | `receptord failed` with `load kernel BTF: ...`. |
| All 28 `KernelLayout` fields resolvable | Every field offset is resolved at startup before loading BPF programs. | `resolve kernel layout: <root>.<path>: ...`, naming every missing field. |
| cgroup v2 mounted (unified hierarchy) | Cgroup IDs are cgroup v2 kernfs IDs, and resource deltas read v2 interface files. | Attribution and resource deltas do not work (`receptord` does not validate this at startup). |
| `tp_btf` attach | Required TCP sensors (`tcp_set_state`, `tcp_probe`, `tcp_retransmit`) and conditional `skb_drop`. | Load fails and rolls back. |
| `kfree_skb` reason argument (Linux >= 5.17) | Enables `skb_drop` (`FEATURE_SKB_DROP_REASON`) with BTF-resolved `DROP_REASON_FILTER`. | `skb_drop` is omitted before load, and `FEATURE_SKB_DROP_REASON` is reported absent. |
| `fentry` and `fexit` attach (trampolines; requires ftrace direct calls on arm64, added in Linux 6.4) | Optional trampoline sensor groups (`udp_`, `tcp_v4_`, `tcp_v6_`, `tcp_sendmsg`, `tcp_conn_`). | Unsupported optional programs are skipped and logged; required `tp_btf` sensors remain active. |
| `CAP_BPF` and `CAP_PERFMON` | Loading and attaching BPF programs and maps. | `CAP_BPF and CAP_PERFMON required: ...`. |
| `BPF_MAP_LOOKUP_AND_DELETE_BATCH` on `LRU_PERCPU_HASH` | Preferred chunked flow-map drain (expected from Linux 5.6). | Falls back to iterate-then-delete, logged as `drain_path=iterate`. |

The specification (`docs/SRS.md` r3) sets the full-feature kernel baseline at Linux `>= 5.15` on `x86_64` and `>= 6.4` on `arm64`, with BTF and cgroup v2, and permits graceful degradation to `tp_btf`-only mode on `arm64 < 6.4`.

## Tested kernels

The Phase-0 gate run and the subsequent rerun of the three required matrix rows (`make matrix`) tested five kernel targets:

| Target | Kernel | Arch | VM | Role |
| --- | --- | --- | --- | --- |
| `colima` | 6.8.0-39-generic | arm64 | Colima, through the dev container | required |
| `ubuntu-2204-x86_64` | 5.15.0-194-generic | x86_64 | Lima, QEMU TCG (emulated) | required |
| `debian-12-x86_64` | 6.1.0-53-cloud-amd64 | x86_64 | Lima, QEMU TCG (emulated) | required |
| `debian-12-arm64` | 6.1.0-53-cloud-arm64 | arm64 | Lima, vz | informational |
| `ubuntu-2204-arm64` | 5.15.0-194-generic | arm64 | Lima, vz | informational |

Recorded results from [docs/phase0-gate.md](../../phase0-gate.md):

| Test | 6.8 arm64 | 5.15 x86_64 | 6.1 x86_64 | 6.1 arm64 (info) | 5.15 arm64 (info) |
| --- | --- | --- | --- | --- | --- |
| `gate.TestGateFieldReads` | PASS | PASS | PASS | FAIL (fexit attach) | FAIL (fexit attach) |
| `gate.TestGateSetStateOnly` | PASS | PASS | PASS | PASS | PASS |
| `bpfload` load, rollback, and optional-group tests | PASS | PASS | PASS | trampoline tests FAIL; optional-group tests not run | same |
| `kernlayout.TestResolveRunningKernel` | PASS | PASS | PASS | PASS | PASS |
| `sensors.TestTCPSensors` | PASS | PASS | PASS | not run | not run |
| `sensors.TestUDPSensors` | PASS | PASS | PASS | not run | not run |
| total | 46/46 | 48/48 | 48/48 | 37/40 | 37/40 |

`scripts/matrix.sh` also compiles and runs the `harvest` and `agent` privileged test binaries; [docs/phase0-gate.md](../../phase0-gate.md) does not yet record separate rows for them on the Lima kernels. On Colima 6.8 arm64, `make test-priv` passes across the full repository, including the precursor sensor tests (`TestSyncConnectErrors`, `TestTCPSendmsgSnapshot`, `TestZeroWindowEdge`, `TestListenOverflowAndRetransmit`, `TestSkbDropSensor`, and `TestPrecursorRateLimiting`).

Every Lima VM provides `/sys/kernel/btf/vmlinux` and mounts `/sys/fs/cgroup` as `cgroup2`.

## The arm64 fentry limit

On arm64 6.1 and arm64 5.15, attaching the `fexit` probe failed with `attach program gate_tcp_sendmsg: create raw tracepoint: not supported` (`ENOTSUPP`, 524). Loading itself succeeded because the verifier accepted every program. Attaching `fentry` and `fexit` to kernel functions requires ftrace direct calls; both arm64 kernel configs omit `CONFIG_HAVE_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, whereas Ubuntu 5.15 x86_64 enables `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS=y`. Upstream Linux added arm64 BPF trampolines in 6.0 and ftrace direct-call support in 6.4.

Observed evidence and remaining gaps:

- The Phase-0 gate run observed `fexit` failing on `gate_tcp_sendmsg` and rolled back before trying `gate_udp_sendmsg`, so `fentry` failure is inferred from the shared trampoline and direct-call path rather than directly observed.
- We tested arm64 5.15 (fails), arm64 6.1 (fails), and arm64 6.8 (passes), with no arm64 6.4 kernel tested yet.
- `tp_btf` attaches on all five tested kernels, and `TestGateSetStateOnly` verified 8 socket and cgroup fields through `tp_btf` on both arm64 5.15 and 6.1.

To handle kernels without trampoline support, `receptord` puts all `fentry` and `fexit` sensors into optional prefix groups (`udp_`, `tcp_v4_`, `tcp_v6_`, `tcp_sendmsg`, and `tcp_conn_`) while keeping the `tp_btf` sensors required (`tcp_set_state`, `tcp_probe`, `tcp_retransmit`, and conditional `skb_drop`). On a kernel that cannot attach trampolines, `receptord` skips the optional programs, logs each skipped program, and keeps the `tp_btf` sensors active ([Operating](../user-guide/operating.md#degraded-mode-on-arm64-kernels-older-than-64)). `TestAgentEndToEndLocal/WithoutFentry` tests this fallback path by injecting `ENOTSUPP`; we have not yet run the full sensor and agent test suites directly on an arm64 kernel below 6.4.

`docs/SRS.md` (`r3`) incorporates these Phase-0 gate findings into the per-architecture kernel matrix (`x86_64` 5.15, 6.1, 6.6+ LTS; `arm64` 6.6+ LTS). Two verification gaps remain open: no `x86_64` kernel at or above 6.6 LTS and no `arm64` 6.4 kernel have been tested yet (the current 6.6+ row is `arm64` 6.8, which is not an upstream LTS release).

## Kernel struct field verification

All 28 `KernelLayout` fields resolve (`present = 1`) from BTF on all five tested kernels. Live read verification stands as follows:

- On the 3-row Phase-0 / MVP kernel matrix (`colima` 6.8 arm64, `ubuntu-2204-x86_64` 5.15, and `debian-12-x86_64` 6.1), `TestGateFieldReads`, `TestTCPSensors`, and `TestUDPSensors` live-verified 23 of the 28 fields (14 via the gate probes plus `sk_protocol`, `sk_err`, `tp_bytes_received`, `tp_segs_in`, `msg_namelen`, `skb_head`, `skb_network_header`, `skb_transport_header`, and `sk_v6_daddr`).
- On Colima 6.8 arm64, the remaining 5 fields (`sk_state`, `sk_ack_backlog`, `sk_max_ack_backlog`, `icsk_accept_qlen`, and `skb_sk`) are now live-verified by the precursor sensor tests (`TestTCPSendmsgSnapshot`, `TestListenOverflowAndRetransmit`, and `TestSkbDropSensor` in `internal/sensors/precursors_priv_test.go`). All 28 `KernelLayout` fields are therefore live-verified on Colima 6.8.
- The 5 newly added precursor sensor tests have not yet been rerun across the Lima 5.15 and 6.1 VMs, and `x86_64` 6.6+ LTS and `arm64` 6.4 remain untested.

Offsets that differ between kernels (from `TestResolveRunningKernel`):

| Field | 5.15 | 6.1 | 6.8 arm64 |
| --- | --- | --- | --- |
| `sk_cgroup` | 688 | 648 | 648 |
| `sk_userlocks` | 544, bits 4..7 | 512, bits 4..7 | 512, bits 4..7 |
| `sk_protocol` | 548 (u16) | 516 (u16) | 516 (u16) |
| `tp_srtt_us` | 1632 | 1632 | 1672 |
| `tp_bytes_acked` | 1456 | 1456 | 1784 |
| `tp_segs_out` | 1440 | 1440 | 1536 |
| `tp_snd_wnd` / `tp_rcv_wnd` | 1532 / 1808 | 1532 / 1808 | 1428 / 1696 |
| `icsk_accept_qlen` | 1012 | 1004 | 988 |
| `skb_head` / `network_header` / `transport_header` | 192 / 180 / 178 | 200 / 184 / 182 | 200 / 184 / 182 |

## Toolchain facts

| Item | Value |
| --- | --- |
| Rust | `nightly-2026-12-24`, target `bpfel-unknown-none`, `build-std = ["core"]` |
| `aya-ebpf` | 0.3.0 |
| `bpf-linker` | 0.13.0, `--btf`, `--disable-expand-memcpy-in-order` |
| `cilium/ebpf` | v0.22.0 |
| Go | 1.26.11 |
| CO-RE relocations | 0 in both objects |
| `RECEPTOR_CONFIG` | Works as `.rodata` (232 B); no map fallback needed |
| `SOCK_CTX` BTF | Created from the ELF's own BTF on every kernel |

## Running the matrix

```
make matrix
MATRIX_INFO_VMS="debian-12-arm64 ubuntu-2204-arm64" make matrix
```

Running the Lima rows requires `limactl` on the host. See [Testing](../developer-guide/testing.md#kernel-matrix) and [Matrix VMs](../troubleshooting.md#the-matrix-vms) for setup and troubleshooting details.
