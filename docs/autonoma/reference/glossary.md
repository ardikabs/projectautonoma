# Glossary

Short definitions of Autonoma and telemetry terms used across these docs. For a
topic-by-topic guide to Linux eBPF, hooks, maps, and kernel socket jargon, see
the [eBPF and kernel jargon guide](bpf-jargon.md).

**Active close.** A TCP socket going `ESTABLISHED -> FIN_WAIT1`: the local side
closed first. Counted in `active_closes`.

**aya / aya-ebpf.** The Rust library the BPF programs are written with
(0.3.0). It provides the program and map macros and the helper bindings.

**Batch.** One `ReceptorTelemetryBatch` message. A window produces one batch,
or several parts when split.

**boot_time_unix_ns.** `CLOCK_REALTIME - CLOCK_MONOTONIC`, sent with every
batch, so `unix_ns = boot_time_unix_ns + mono_ns`.

**BTF.** BPF Type Format: type information of the kernel
(`/sys/kernel/btf/vmlinux`) and of the BPF object. receptord resolves kernel
struct offsets from the kernel's BTF; tp_btf and fentry programs need it to
attach.

**cgroup id.** The kernfs id of a cgroup v2 directory, equal to its inode
number on 64-bit kernels. Read in the kernel from the socket as
`sk->sk_cgrp_data.cgroup->kn->id`.

**cgroup root.** The cgroup v2 mount point receptord resolves ids against
(`--cgroup-root`, by default the host tree mounted at `/host/sys/fs/cgroup`).

**cilium/ebpf.** The Go library that parses, loads and attaches the BPF
object (v0.22.0).

**Connect failure.** A failed outbound TCP connection: either an asynchronous
`SYN_SENT -> CLOSE` transition (with `sk_err`) or a synchronous negative return
from `tcp_v4_connect` / `tcp_v6_connect` (with `-ret`). Counted in
`connect_failures` and reported as a `CONNECT_FAILURE` signal.

**Control plane.** `nucleusd`: receives all receptords' telemetry and serves
it. The SRS also assigns it correlation and anomaly detection, not yet
implemented.

**CO-RE.** Compile Once, Run Everywhere: the libbpf mechanism where the loader
rewrites field offsets in BPF instructions from relocations in the object.
The Rust toolchain emits none (`CoreRelocCount = 0`), so receptord uses
offset injection instead.

**Data plane.** `receptord`: the per-node agent with the kernel sensors.

**Direction.** Whether a flow is the local workload serving (`INGRESS`) or
calling out (`EGRESS`), decided once per socket. See
[Architecture](../developer-guide/architecture.md#direction-rules).

**Directive.** A `NucleusDirective` message from `nucleusd` to receptord:
the initial settings directive (`flush_interval_ms`) or a per-batch ack.

**Drain.** Emptying an epoch flow map after the flip, with
`BPF_MAP_LOOKUP_AND_DELETE_BATCH` in chunks of 256 keys (or iterate-then-delete
as a fallback).

**EGRESS.** Service OUT: a socket that initiated a connection or sends to
peers (an outbound dependency). Keys carry `remote_port`; `local_port` is 0.

**Endpoint.** In the `nucleusd` API, one remote peer of a workload:
`(direction, protocol, remote_ip, remote_port, local_port)` with cumulative
totals.

**Epoch.** Which of the two flow maps (`FLOW_STATS_0`, `FLOW_STATS_1`) the
kernel is writing into, selected by `FLOW_EPOCH[0]`. Userspace flips it every
window and drains the other map.

**fentry / fexit.** BPF tracing programs attached at the entry or exit of a
kernel function through a BPF trampoline. On arm64 they need kernel 6.4 or
later. Autonoma uses 11 optional `fentry`/`fexit` programs for UDP accounting,
synchronous TCP connect errors, `tcp_sendmsg_locked` snapshots, and
listen-queue overflows.

**FieldLoc.** The 8-byte location of one kernel struct member (offset, bit
position and width, size, present) that userspace resolves and injects.

**Flow key.** `FlowKey`: `(cgroup_id, remote_ip, remote_port, local_port,
protocol, direction, family)`, the identity under which the kernel aggregates
counters.

**Flow record.** `FlowWindowRecord`: one flow key's counters for one window.

**Flush interval.** The window length, 100 ms to 10 s, 500 ms by default, set
by `nucleusd`'s directive.

**INGRESS.** Service IN: an accepted socket, or a UDP socket bound to an
explicit port. Keys carry the local service port; `remote_port` is 0.

**KernelLayout.** The 29 `FieldLoc` values (232 bytes) for the kernel fields
the sensors read, packed into the 240-byte `RECEPTOR_CONFIG` global alongside
the precursor rate-limit parameters.

**kread.** The Rust module of field readers that read
`bpf_probe_read_kernel(base + offset)` at an injected `FieldLoc`.

**Mid-life socket.** A TCP socket first seen after its handshake (for example
open before receptord started). Its direction comes from rule 2 and its
snapshots start at the current counters.

**Node scope.** `cgroup_id = 0`: traffic whose owning cgroup could not be
read.

**nucleus / nucleusd.** The control plane daemon.

**Offset injection.** Resolving kernel struct field offsets in userspace from
BTF and writing them into the object's `.rodata` before load, instead of
CO-RE. The SRS §5.4 fallback, adopted after measurement.

**Optional program group.** Programs whose names start with a prefix in
`agent.OptionalPrefixes` (`udp_`, `tcp_v4_`, `tcp_v6_`, `tcp_sendmsg`,
`tcp_conn_`). If a kernel cannot attach trampolines (arm64 below 6.4), those
programs are skipped instead of failing the load.

**Part.** One message of a split window (`window_part` of
`window_part_count`).

**Precursor / signal.** A discrete event that may precede a failure,
delivered through the `PRECURSOR_EVENTS` ring buffer as a `PrecursorRecord`
(bounded by the per-CPU token-bucket rate limiter). All five signal kinds are
implemented: `ZERO_WINDOW_LOCAL`, `ZERO_WINDOW_REMOTE`, `SKB_DROP`,
`LISTEN_OVERFLOW`, and `CONNECT_FAILURE`.

**PSI.** Pressure Stall Information: the `some` and `full` stall time totals in
`cpu.pressure`, `memory.pressure` and `io.pressure`. receptord sends their
per-window deltas.

**Reason code.** `PrecursorRecord.reason_code`: positive errno for
`CONNECT_FAILURE`, `1` (accept queue) or `2` (SYN queue) for
`LISTEN_OVERFLOW`, or the kernel's `skb_drop_reason` code for `SKB_DROP`.

**receptor / receptord.** The data plane daemon.

**Resource delta.** `CgroupResourceDelta`: a cgroup's CPU, memory and PSI
changes over one window, plus instantaneous memory.

**Ring buffer.** `PRECURSOR_EVENTS`, a 512 KiB BPF ring buffer.

**Rule 1 / rule 2.** The socket direction rules: rule 1 classifies TCP sockets
observed at establishment (`SYN_SENT -> ESTABLISHED` = `EGRESS`;
`SYN_RECV -> ESTABLISHED` = `INGRESS`), and rule 2 classifies UDP sockets and
mid-life TCP sockets using `SOCK_BINDPORT_LOCK` (`8`) or
`sk_max_ack_backlog > 0`.

**Self-health.** `ReceptorSelfHealth`: receptord's drop counters, window
counts, flow map capacity and active features.

**SOCK_CTX.** The `SK_STORAGE` map holding one `SockCtx` per tracked socket:
its direction-resolved key, counter snapshots and flags. Freed with the socket.

**srtt.** The kernel's smoothed round-trip time, `tcp_sock.srtt_us`, stored
×8; a sample is `srtt_us >> 3` in microseconds.

**tp_btf.** A BTF-enabled raw tracepoint program. It attaches on every
supported kernel and architecture. Autonoma's four required sensors
(`tcp_set_state`, `tcp_probe`, `tcp_retransmit`, and `skb_drop` on 5.17+) are
`tp_btf`.

**v4-mapped.** An IPv6 address of the form `::ffff:a.b.c.d` carrying an IPv4
address. The kernel key stores IPv4 this way with `family = 2`.

**Whitelist.** `abi.CheckWhitelist`: the check that only passive program types
and no forbidden helpers or kfuncs are in the object (NFR-1).

**Window.** The time span one harvest covers, `[window_start_mono_ns,
window_end_mono_ns]`. Flow counters are per-window deltas.

**Workload.** In `nucleusd`, one cgroup on one node, identified by
`(node, cgroup_id)`.
