# Software Requirements Specification (SRS)

## Platform: **Autonoma**, Component: `receptord` (Passive eBPF Data-Plane)

* **Platform Name:** **Autonoma** *(inspired by the biological autonomic nervous system: the self-governing network that senses internal or external changes and keeps the entire organism stable without manual intervention)*

* **Data-Plane Daemon (This Spec):** `receptord` (Peripheral kernel sensory agent)

* **Control-Plane Daemon (Upstream Peer):** `nucleusd` (Central correlation, anomaly engine, and future homeostasis controller)

* **Version:** `0.1.0` (Milestone 1: Pure Passive Receptor)

* **Document Revision:** `r3`, December 25, 2026 (see [Appendix A](#appendix-a-revision-log) for changes from `r2`)

* **Status:** Revised Baseline (Phase-0 gate amendments applied; pending re-approval)

* **Architecture Stack:** Rust (`aya-ebpf`, `#![no_std]`) in Kernel Space | Go (`cilium/ebpf`) in Userspace | gRPC (`autonoma.v1` `proto3`) Shared Wire Contract

## 1. Executive Summary & Mission Statement

Within the **Autonoma** platform, **`receptord` v0.1** is a privileged, lightweight Linux node daemon deployed as a Kubernetes **DaemonSet** (or bare-metal `systemd` unit) that forms the peripheral **Data Plane** feeding the central **`nucleusd` Control Plane**.

> **Milestone 1 Mission ("Watch, Never React"):** Acting strictly as Autonoma's afferent sensory receptors, `receptord` passively observes, attributes, and streams bidirectional (**IN** and **OUT**) TCP and UDP telemetry, container outbound endpoint inventories, transport-layer anomaly precursors, and co-timestamped cgroup v2 resource metrics to `nucleusd`, with **zero packet mutation, zero socket mutation, zero control-plane enforcement, zero target-process instrumentation, and strictly bounded host overhead.**

The primary engineering deliverables of Milestone 1 are:

1. A rock-solid, zero-interference **Data-Plane sensor (`receptord`)** combining Rust eBPF programs with a Go userspace collector.

2. A **stable, forward-compatible wire interface (`autonoma.v1` gRPC/Protobuf)** shared between `receptord` (Data Plane) and `nucleusd` (Control Plane), designed so Milestone 2 can layer autonomic homeostasis responses (such as on-the-fly container endpoint gating, "stop-and-go" access control) without breaking schema identity.

## 2. System Context & Architectural Boundaries

### 2.1 Autonoma Data-Plane (`receptord`) vs. Control-Plane (`nucleusd`) Split

```
+-----------------------------------------------------------------------------------+
| Autonoma Peripheral Node (Kubernetes Worker Node / Bare-Metal Linux Host)         |
|                                                                                   |
|  +-----------------------------------------------------------------------------+  |
|  | receptord (Go Userspace Daemon - cilium/ebpf)                               |  |
|  |  - ELF Loader, BTF Feature Probe & bpf_link Lifecycle Manager               |  |
|  |  - Cgroup v2 Inode -> Pod/Container Resolver & Resource Reader (CPU/Mem/PSI)|  |
|  |  - Epoch-Flip Flow Map Harvester + RingBuf Consumer                         |  |
|  |  - Bounded Ring Queue & mTLS gRPC Stream Client                             |  |
|  +--------------------+-----------------------------------+--------------------+  |
|                       ^ Epoch Map Batch Drain             ^ Async RingBuf Push    |
|  =====================|===================================|=====================  |
|  Kernel Space (Ring 0)|         Rust (aya-ebpf)           |                       |
|  +--------------------+---------------+-------------------+--------------------+  |
|  | Continuous Baseline Plane          | Discrete Precursor Plane               |  |
|  | - tp_btf: sock/inet_sock_set_state | - tp_btf: skb/kfree_skb (>= 5.17)      |  |
|  | - tp_btf: tcp/tcp_probe (RTT, wnd) | - tp_btf: tcp/tcp_retransmit_skb       |  |
|  | - fexit: tcp_sendmsg,              | - Zero-Window edge detect (tcp_probe)  |  |
|  |   tcp_v4_connect, tcp_v6_connect   | - fentry: tcp_conn_request             |  |
|  | - fentry: udp_sendmsg,             | - fexit: tcp_v4/v6_syn_recv_sock       |  |
|  |   udpv6_sendmsg, skb_consume_udp   | - Connect failure (inet_sock_set_state)|  |
|  +------------------------------------+----------------------------------------+  |
+-----------------------------------------------------------------------------------+
                                        |
                                        | Persistent gRPC Stream (autonoma.v1)
                                        v
+-----------------------------------------------------------------------------------+
| Autonoma Control Plane: nucleusd (Out of Scope for Data-Plane Binary)             |
|  - Internal vs. External Endpoint Classification (Cluster/VPC CIDR matching)      |
|  - Endpoint Call <-> Container Resource Spike Correlation                         |
|  - Fleet-wide Streaming Anomaly Detection (EWMA / CUSUM / Z-Score)                |
|  - Northbound Query APIs, Prometheus/OTel Exposition, Future Policy Command Center|
+-----------------------------------------------------------------------------------+
```

All kernel programs are tracing programs attached through `bpf_link`. `receptord` v0.1 attaches **no** cgroup-scoped programs (including `sock_ops`), so it never alters per-socket callback flags or socket options.

### 2.2 Explicit Non-Goals for Milestone 1 (`v0.1`)

* **No Efferent / Motor Reaction Yet:** `receptord` v0.1 operates exclusively on the sensory (afferent) pathway. It will not drop packets, reject `connect()`/`sendmsg()` calls, modify socket options (`setsockopt`, `bpf_setsockopt`), change per-socket BPF callback flags (`bpf_sock_ops_cb_flags_set`), or alter TCP congestion control.

* **No Local Node Anomaly Scoring or Prometheus Server:** Statistical baseline modeling and `/metrics` endpoints reside in `nucleusd` to keep worker-node CPU/memory minimal and predictable.

* **No L7 Payload or TLS Inspection:** `receptord` reads exclusively L3/L4 kernel socket structures and metadata; it never attaches `uprobes` to application binaries or inspects socket payload buffers.

* **No In-Kernel Workload Filtering:** Namespace/cgroup filters (`FR-4.2`) are applied in userspace before serialization. Kernel maps still aggregate all workloads in v0.1.

### 2.3 Deployment Boundary

* Cgroup IDs returned in kernel context are **host cgroup-namespace** kernfs IDs. Under Kubernetes, the pod's own `/sys/fs/cgroup` is scoped to the pod's cgroup namespace and cannot be used for resolution.

* The DaemonSet MUST therefore either run in the host cgroup namespace or mount the host cgroup v2 hierarchy read-only (default mount point `/host/sys/fs/cgroup`, configurable). All inode walks, `fsnotify` watches, and accounting-file reads (`FR-3`) operate on that host hierarchy.

* The DaemonSet MUST be able to read `/sys/kernel/btf/vmlinux` for feature probing and kernel-layout resolution (`§5.4`).

## 3. Functional Requirements

### 3.1 Bidirectional (IN & OUT) TCP and UDP Flow & Endpoint Inventory (`FR-1`)

* **FR-1.1 (Dual-Protocol & Dual-Stack Support):** `receptord` MUST capture socket-boundary telemetry for both **TCP (`IPPROTO_TCP = 6`)** and **UDP (`IPPROTO_UDP = 17`)** across **IPv4** and **IPv6** (including IPv4-mapped IPv6 addresses normalized to IPv4).

  * **v4-mapped de-duplication:** IPv6 entry points that delegate IPv4-mapped traffic to their IPv4 counterpart (`tcp_v6_connect` → `tcp_v4_connect`, `udpv6_sendmsg` → `udp_sendmsg`, `tcp_v6_syn_recv_sock` → `tcp_v4_syn_recv_sock`) MUST skip v4-mapped destinations / IPv4 `skb`s so each operation is counted exactly once.

* **FR-1.2 (Strict Service Directionality):** Every flow record MUST be classified relative to the local workload's `cgroup_id`:

  * `DIRECTION_INGRESS` (**Service IN**): Passive server sockets accepting inbound TCP connections or receiving UDP datagrams on locally bound service ports.

  * `DIRECTION_EGRESS` (**Service OUT**): Active client sockets initiating outbound TCP/UDP `connect()` calls or transmitting unconnected UDP datagrams (`sendto` / `sendmsg`).

  * **Classification rules.** Direction is decided **once per socket** and stored in the `SOCK_CTX` socket-local storage (`§5.1`), so every later counter (tx, rx, RTT, retransmits) on that socket lands on the same flow key:

    1. **TCP observed from establishment:** `TCP_SYN_SENT → TCP_ESTABLISHED` ⇒ `EGRESS`; `TCP_SYN_RECV → TCP_ESTABLISHED` (accepted child socket) ⇒ `INGRESS`.

    2. **UDP sockets, and TCP sockets first observed mid-life** (e.g., connections that existed before `receptord` started): `INGRESS` if the local port was explicitly bound (`sk->sk_userlocks & SOCK_BINDPORT_LOCK`), otherwise `EGRESS`. Replies received on an `EGRESS` UDP socket (e.g., DNS answers) are therefore counted as `rx_*` of the `EGRESS` flow, not as `INGRESS`.

* **FR-1.3 (Complete Outbound Endpoint Discovery):** For every monitored container/cgroup, `receptord` MUST report all distinct outbound endpoints `(protocol, remote_ip, remote_port)` contacted or attempted during the collection window:

  * MUST include successful TCP sessions, failed TCP handshakes (`ECONNREFUSED`, `ETIMEDOUT`, `ENETUNREACH`, `EHOSTUNREACH`), connected UDP flows, and unconnected UDP datagrams (e.g., DNS `UDP/53` or custom telemetry/RPC ports).

  * Asynchronous TCP failures (RST or SYN timeout after a non-blocking `connect()` returned `0`/`EINPROGRESS`) MUST be detected from the `TCP_SYN_SENT → TCP_CLOSE` state transition. Synchronous failures (negative return from `tcp_v4_connect` / `tcp_v6_connect`, e.g., no route) MUST be detected at `fexit`.

  * Provides the foundational dataset for `nucleusd` to classify endpoints as `INTERNAL` vs. `EXTERNAL` and prepare future per-endpoint gating policies.

* **FR-1.4 (Directional Volumetric Deltas):** Per canonical flow key, `receptord` MUST emit per-window delta counters for:

  * `tx_bytes`, `rx_bytes`

  * `tx_packets`, `rx_packets`

  * `connect_attempts`, `connect_successes`, `connect_failures`, and `active_closes`.

  * **Counter sources:**

    * **TCP bytes/packets:** deltas of the socket's cumulative `tcp_sock` counters (`bytes_acked` → `tx_bytes`, `bytes_received` → `rx_bytes`, `segs_out` → `tx_packets`, `segs_in` → `rx_packets`) against the last snapshot held in `SOCK_CTX`. Snapshots are advanced at `tcp_probe`, `fexit:tcp_sendmsg`, and the final transition to `TCP_CLOSE`. A socket first observed mid-life starts its snapshot at the current values, so pre-existing history is never back-counted.

    * **UDP bytes/packets:** the `len` argument of `udp_sendmsg` / `udpv6_sendmsg` (tx) and `skb_consume_udp` (rx); one datagram = one packet.

    * **Connect counters:** `CLOSE → SYN_SENT` ⇒ `connect_attempts`; `SYN_SENT → ESTABLISHED` ⇒ `connect_successes`; `SYN_SENT → CLOSE` or synchronous `connect` error ⇒ `connect_failures` (a synchronous error that never reached `SYN_SENT` also counts one attempt). `ESTABLISHED → FIN_WAIT1` ⇒ `active_closes`.

* **FR-1.5 (Flow Key Cardinality Rules):** To keep `FLOW_STATS` bounded and meaningful:

  * `EGRESS` keys set `local_port = 0` (ephemeral client ports are aggregated).

  * `INGRESS` keys set `remote_port = 0` (peer ephemeral ports are aggregated) and carry the local service port in `local_port`.

  * Discrete `PrecursorEvent`s (`FR-2`) keep the actual ports for forensics.

### 3.2 Transport-Layer Early Anomaly Precursors (`FR-2`)

* **FR-2.1 (TCP RTT Distribution Summaries):** For active TCP flows, `receptord` MUST sample kernel smoothed RTT at `tcp_probe` and aggregate per-window `srtt_sum_us`, `srtt_min_us`, `srtt_max_us`, and `srtt_samples`, plus window `retransmits` (from `tcp_retransmit_skb`).

  * `tcp_sock.srtt_us` is stored left-shifted by 3 (×8); the sample value MUST be `srtt_us >> 3`. Samples of `0` (no RTT measured yet) are skipped.

* **FR-2.2 (Directional Backpressure Signals):** `receptord` MUST emit discrete precursor signals distinguishing local saturation from downstream dependency saturation:

  * `ZERO_WINDOW_LOCAL` (`INGRESS` or `EGRESS` socket): The local container last advertised `tcp_sock.rcv_wnd == 0` to its peer (application stalled draining its receive buffer due to GC, lock contention, or CPU throttling).

  * `ZERO_WINDOW_REMOTE` (`INGRESS` or `EGRESS` socket): The remote peer advertises `tcp_sock.snd_wnd == 0` to the local container (peer choking prior to throwing connection/HTTP errors).

  * Both zero-window signals are **edge-triggered**: one event when the window enters zero, re-armed when it reopens (state bits in `SOCK_CTX`). The event's `direction` is the socket's flow direction.

  * `LISTEN_QUEUE_OVERFLOW` (`INGRESS`): Inbound SYN or accept-queue pressure on a container's listening socket, with `reason_code`:

    * `1 = ACCEPT_QUEUE_FULL`: the accept queue is full at `tcp_conn_request` (`sk_ack_backlog > sk_max_ack_backlog`, the SYN is dropped), or `tcp_v4/v6_syn_recv_sock` returned `NULL` with the accept queue full (a completed handshake is dropped).

    * `2 = SYN_QUEUE_FULL`: the request queue is at capacity at `tcp_conn_request`. Depending on `tcp_syncookies`, the kernel may answer with a SYN cookie instead of dropping; `nucleusd` interprets accordingly.

* **FR-2.3 (Actionable Kernel Packet Drop Forensics):** On kernels whose `skb/kfree_skb` tracepoint carries a `reason` argument (Linux `>= 5.17`, detected from BTF at startup), `receptord` MUST capture drop events with their `skb_drop_reason` code, filtering out benign codes so only actionable drops (e.g., `SOCKET_RCVBUFF`, `PROTO_MEM`, `TCP_CSUM`, `NETFILTER_DROP`, `QDISC_DROP`) cross into userspace.

  * Enum values of `skb_drop_reason` are **not stable across kernel versions**. Kernel code MUST NOT compare against hard-coded numbers or ranges. Go userspace resolves the enum from `/sys/kernel/btf/vmlinux` and populates `DROP_REASON_FILTER` with every value **except** a configurable benign denylist (default: `NOT_DROPPED_YET`, `CONSUMED`, `NOT_SPECIFIED`, `SOCKET_CLOSE`). Values absent from the map are discarded in-kernel and counted in `skb_events_filtered`.

  * When `skb->sk` is `NULL` (drops before socket lookup), the event carries `cgroup_id = 0` and is reported under a node-scope `WorkloadSnapshot` (`cgroup_id = 0`).

  * On kernels `< 5.17` the program is not loaded and `FEATURE_SKB_DROP_REASON` is absent from `ReceptorSelfHealth.active_features`.

* **FR-2.4 (Connect Failure Signals):** Every TCP connect failure (`FR-1.3`) MUST additionally emit a `SIGNAL_CONNECT_FAILURE` precursor event (`EGRESS`) whose `reason_code` is the positive errno (`sk->sk_err` at `SYN_SENT → CLOSE`, or `-ret` at `fexit`). `reason_code = 0` means the application closed the socket before the handshake completed.

* **FR-2.5 (Precursor Rate Limiting):** Precursor emission MUST be bounded by a per-CPU token bucket (default `2,000` events/s/CPU, burst `256`, configurable). Rate-limited events are counted in `precursor_events_ratelimited` and never reach the ring buffer, so drop storms cannot exhaust the userspace CPU budget (`NFR-4`).

### 3.3 Cgroup v2 Workload Attribution & Resource-Spike Correlation (`FR-3`)

* **FR-3.1 (Cgroup v2 Identity Resolution):**

  * Kernel eBPF programs MUST tag every map key and ring-buffer event with the **socket-owner** cgroup v2 ID, read from `sk->sk_cgrp_data.cgroup->kn->id` (layout per Linux `>= 5.15`). Every attached hook receives a `struct sock *` or `struct sk_buff *`, so no hook relies on `bpf_get_current_cgroup_id()` (see `NFR-5`).

  * Go userspace MUST maintain an event-driven cache (`fsnotify` + initial walk over the host cgroup v2 hierarchy, `§2.3`) mapping 64-bit cgroup v2 directory inodes to workload metadata: Kubernetes `namespace`, `pod_uid`, `pod_name`, `container_id`, `container_name`, or bare-metal `systemd` unit name.

* **FR-3.2 (Co-Timestamped Cgroup Resource Snapshots):** To let `nucleusd` determine *whether calling or serving a specific endpoint triggers a container CPU/memory preparation or execution spike*, `receptord` MUST sample cgroup v2 accounting files on every harvest tick for all cgroups with active network flows:

  * **CPU (`cpu.stat`):** `usage_usec` delta, `nr_throttled` delta, and `throttled_usec` delta.

  * **Memory (`memory.current`, `memory.peak`, `memory.events`):** Instantaneous `memory.current` bytes, `memory.peak` (Linux `>= 5.19`), plus `high`, `max`, `oom`, and `oom_kill` event deltas.

  * **Pressure Stall Information (`cpu.pressure`, `memory.pressure`, `io.pressure`):** `some` and `full` `total` stall microsecond deltas for all three resources.

  * Any file or field the running kernel does not provide (no `memory.peak`, PSI disabled via `psi=0`, no cgroup-level `cpu.pressure` `full` line) is reported as `0`, and the matching `Feature` is absent from `active_features`, so `nucleusd` can tell "unsupported" from "zero".

* **FR-3.3 (Unified Monotonic Timeline):** Every eBPF precursor event, flow harvest window, and cgroup resource sample MUST be stamped with `CLOCK_MONOTONIC` nanoseconds (`bpf_ktime_get_ns()` in Ring 0; `clock_gettime(CLOCK_MONOTONIC)` via `golang.org/x/sys/unix` in Go, not Go's opaque runtime monotonic reading) paired with `boot_time_unix_ns` so events across kernel and userspace align deterministically in `nucleusd`.

  * `boot_time_unix_ns` MUST be recomputed per batch as `CLOCK_REALTIME − CLOCK_MONOTONIC` (sampled back-to-back) so NTP steps are reflected.

### 3.4 `receptord` <-> `nucleusd` Interface & Lifecycle (`FR-4`)

* **FR-4.1 (Bidirectional gRPC Streaming Contract):** `receptord` MUST maintain a persistent, auto-reconnecting gRPC bidirectional stream (`NucleusIngress.StreamTelemetry`) secured via TLS/mTLS to `nucleusd`.

  * **Batch size cap:** A serialized `ReceptorTelemetryBatch` MUST NOT exceed `max_batch_bytes` (default `256 KiB`). A harvest window that exceeds it is split at `WorkloadSnapshot` boundaries into parts sharing the same window bounds, each with its own `sequence_no` and with `window_part` / `window_part_count` set.

* **FR-4.2 (Dynamic Passive Runtime Directives):** Over the reverse stream (`NucleusDirective`), `receptord` v0.1 MUST support passive collection parameters issued by `nucleusd`:

  * `flush_interval_ms` (bounded between `100ms` and `10000ms`, default `500ms`; out-of-range values are clamped).

  * Optional inclusion and exclusion filters by Kubernetes namespace and by cgroup path prefix. An empty include list means "include all"; exclusion always wins over inclusion. Filters apply in userspace before serialization (`§2.2`).

* **FR-4.3 (Local Read-Only Diagnostic Socket):** `receptord` SHOULD provide an optional Unix domain socket (`/run/autonoma/receptord.sock`, disabled or root-0600 by default) exposing health, BPF map utilization, lost-event counters, active features, and live flow dumps to a local `receptorctl` CLI.

* **FR-4.4 (Hook Attachment & Unsupported-Kernel Startup Behavior):** At startup, `tp_btf` sensors (such as `tcp_set_state` and `tcp_probe`) are required, while `fentry`/`fexit` trampoline sensors (such as the `udp_` sensor group) are loaded as optional program groups:

  * When an optional trampoline program fails to attach with `ENOTSUPP` / `EOPNOTSUPP` (for example on `arm64 < 6.4` kernels lacking `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`), `receptord` MUST detach/close the unsupported program, log a startup warning naming each skipped program, and continue running with that sensor group's telemetry/features omitted.

  * When any required hook fails to attach (or an optional hook fails for a reason other than unsupported attach), `receptord` MUST roll back all loaded programs and links and fail fast at startup with a clear error message naming the failing program and the supported kernel floor (`>= 5.15` on `x86_64`, `>= 6.4` on `arm64`; see `NFR-6`).

### 3.5 Forward Compatibility for Milestone 2 Autonomic "Stop-and-Go" Access Control (`FR-5`)

* **FR-5.1 (Policy-Ready Canonical Tuple):** Internal kernel/userspace ABI structs and Protobuf messages MUST use the canonical workload endpoint identity `(cgroup_id, direction, protocol, remote_ip, remote_port)` as encoded in `FlowKey`, with the zeroing rules of `FR-1.5`.

  * For `EGRESS`, this is exactly the information available to Milestone 2 `cgroup/connect4`, `cgroup/connect6`, `cgroup/sendmsg4`, and `cgroup/sendmsg6` programs (destination from the context, caller cgroup from `bpf_get_current_cgroup_id()` in process context). A policy BPF map keyed by `FlowKey` can therefore be consulted directly, enabling `nucleusd` to trigger instant container-level outbound gating without cloud Security Group or `iptables` mutations.

  * Inbound gating hook selection is deferred to the Milestone 2 specification. `INGRESS` keys (`remote_ip`, `local_port`) are already shaped for it.

* **FR-5.2 (Wire Schema Reservation):** The `NucleusDirective` Protobuf definition MUST reserve field numbers `10` through `29` for future autonomic reflex / policy enforcement payloads and revision ACKs so `v0.1` and `v0.2` daemons remain wire-compatible.

## 4. Non-Functional & Zero-Impact Safety Requirements

Non-interference with production host workloads is the highest-priority engineering constraint of `receptord`.

| Requirement ID | Category | Specification & Verification Standard |
| ----- | ----- | ----- |
| **NFR-1** | **Read-Only Hook Whitelist** | `receptord` v0.1 MUST ONLY load `BPF_PROG_TYPE_TRACING` (`fentry`, `fexit`, `tp_btf`) and `BPF_PROG_TYPE_TRACEPOINT` programs. Forbidden: `XDP`, `TC`, `LSM`, `SOCK_OPS`, any `cgroup/*` program, `uprobe`, and the helpers `bpf_override_return`, `bpf_send_signal`, `bpf_probe_write_user`, `bpf_setsockopt`, and `bpf_sock_ops_cb_flags_set`. CI MUST verify the built ELF: every program section is on the whitelist and no forbidden helper ID appears in any program's instructions. |
| **NFR-2** | **Non-Blocking Fail-Open Backpressure** | Kernel `RingBuf::reserve` failures MUST drop the telemetry event immediately and increment a lockless `PerCpuArray` drop counter; emission is pre-bounded by the `FR-2.5` rate limiter. Userspace `nucleusd` connectivity outages MUST buffer at most $N$ batches (configurable, default `64` batches × `256 KiB` `max_batch_bytes` = $\le 16\text{ MiB}$) in a fixed ring buffer, overwriting oldest batches rather than allocating unbounded heap or stalling BPF map draining. |
| **NFR-3** | **Zero-Residue Crash Isolation** | All hooks MUST attach via file-descriptor-backed `bpf_link` objects without pinning links or maps to `bpffs` (unless explicitly configured for hitless upgrades in future versions) and without modifying `netfilter`, `iptables`, `tc` qdiscs, or cgroup program attachments. `kill -9 $(pidof receptord)` MUST immediately detach all kernel programs with zero dropped application packets; `SOCK_CTX` socket storage is released with its map. |
| **NFR-4** | **Strict Resource Ceilings** | BPF maps are pre-allocated and fixed in size after startup, with one bounded exception: `SOCK_CTX` (`64 B` per tracked socket, freed with the socket). **Flow maps:** effective per-epoch capacity = `min(flow_map_capacity, ⌊flow_map_mem_budget / (2 × 72 B × nCPU)⌋)`, defaults `32,768` entries and `128 MiB` (e.g., full capacity up to 27 CPUs; ≈ 6,900 entries on 128 CPUs). The effective value is reported in `flow_map_capacity`. **Ring buffer:** `PRECURSOR_EVENTS` `512 KiB`. **Userspace:** drains use chunked batch lookup (≤ `256` keys per syscall) so per-CPU value buffers never scale with full map size. Steady-state budget at `50,000` active pps/node: `< 2%` of 1 vCPU core and `< 96 MiB` RSS. Because BPF map memory is charged to `receptord`'s memory cgroup, the DaemonSet memory limit MUST be sized as RSS budget + flow-map budget + ring buffer + `SOCK_CTX` headroom. |
| **NFR-5** | **Softirq Context Safety** | Hooks such as `tcp_probe`, `tcp_retransmit_skb`, `kfree_skb`, `inet_sock_set_state`, `tcp_conn_request`, and `tcp_v*_syn_recv_sock` can fire in `softirq`, where `bpf_get_current_cgroup_id()` reflects an interrupted thread. Rust eBPF sensors MUST resolve ownership from `struct sock *` (`sk->sk_cgrp_data.cgroup->kn->id`) in all hooks and MUST NOT call `bpf_get_current_cgroup_id()` in v0.1. With no socket (`skb->sk == NULL`), the cgroup ID is `0`. |
| **NFR-6** | **Kernel & Capability Baseline** | Requires Linux Kernel `>= 5.15` on `x86_64` and `>= 6.4` on `arm64`, with `CONFIG_DEBUG_INFO_BTF=y` and unified **cgroup v2**. On `arm64`, `fentry`/`fexit` trampolines on kernel functions require `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, which Linux added in `6.4` (Phase-0 measurement: `arm64 5.15` and `6.1` fail trampoline attach with `ENOTSUPP`, while `arm64 6.8` passes). On kernels where optional trampoline sensor groups return `ENOTSUPP`, `receptord` degrades gracefully with a startup warning and omits those sensor features while keeping required `tp_btf` sensors active; any unsupported required hook fails fast at startup with a clear error naming the kernel floor (`FR-4.4`). Optional features are probed from BTF at startup and reported in `active_features`: `kfree_skb` drop reasons (`>= 5.17`), `memory.peak` (`>= 5.19`), PSI (`CONFIG_PSI=y`, not disabled at boot). Runs with least-privilege capabilities: `CAP_BPF` and `CAP_PERFMON` only (no cgroup attachment is performed, so `CAP_NET_ADMIN` is not required). |

## 5. Kernel-to-Userspace Binary ABI Specification (Rust <-> Go)

Because `receptord` compiles Rust kernel code (`aya-ebpf`) into an ELF object (`receptord.bpf.o` with `.BTF` and `.maps` sections) loaded by Go (`cilium/ebpf`), both languages share a strict `#[repr(C)]` binary contract with **zero implicit compiler padding**. Load-time compatibility of this toolchain pairing and kernel-struct portability are specified in `§5.4`.

### 5.1 BPF Map Inventory

| ELF Map Symbol | BPF Map Type | Key Type (`Size`) | Value Type (`Size`) | Default Capacity | Purpose |
| ----- | ----- | ----- | ----- | ----- | ----- |
| `FLOW_STATS_0`, `FLOW_STATS_1` | `BPF_MAP_TYPE_LRU_PERCPU_HASH` | `FlowKey` (`32 B`) | `FlowMetrics` (`72 B`) | `32,768` entries each, subject to `NFR-4` budget | Double-buffered (epoch) lockless per-window aggregation of bidirectional TCP/UDP volumetric, connection, and RTT counters. |
| `FLOW_EPOCH` | `BPF_MAP_TYPE_ARRAY` | `u32` (`4 B`) | `u32` (`4 B`) | `1` entry | Active epoch selector (`0` or `1`); written only by userspace. |
| `SOCK_CTX` | `BPF_MAP_TYPE_SK_STORAGE` (`BPF_F_NO_PREALLOC`) | `i32` (`4 B`) | `SockCtx` (`64 B`) | One per tracked socket | Per-socket direction decision, canonical flow key, cumulative-counter snapshots, and edge-trigger state. |
| `PRECURSOR_EVENTS` | `BPF_MAP_TYPE_RINGBUF` | N/A | `PrecursorEvent` (`48 B`) | `512 KiB` | Low-latency async push channel for Zero-Window, listen overflow, connect failure, and actionable `kfree_skb` drops. |
| `PRECURSOR_RATELIMIT` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32` (`4 B`) | `RateLimitState` (`16 B`) | `1` entry | Per-CPU token bucket for `FR-2.5`. |
| `DROP_REASON_FILTER` | `BPF_MAP_TYPE_HASH` | `u32` (`4 B`) | `u8` (`1 B`) | `512` entries | Actionable `skb_drop_reason` values resolved from kernel BTF by userspace (`FR-2.3`). |
| `RECEPTOR_TELEMETRY` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32` (`4 B`) | `ReceptorCounters` (`32 B`) | `1` entry | Self-health counters (`ringbuf_dropped`, `skb_events_filtered`, `sock_ctx_misses`, `precursor_ratelimited`). |

Startup configuration (rate-limit parameters and BTF-resolved kernel struct field offsets per `§5.4`) is passed through a `.rodata` global (`RECEPTOR_CONFIG`) rewritten by `cilium/ebpf` before load, so the verifier can prune disabled branches.

### 5.2 Shared C-Layout Struct Definitions (`#[repr(C)]`)

```rust
// Rust (aya-ebpf): bpf/receptord-ebpf/src/abi.rs
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FlowKey {
    pub cgroup_id: u64,       // offset 0..8   : Owning socket cgroup v2 kernfs id
    pub remote_ip: [u8; 16],  // offset 8..24  : IPv6 or IPv4-mapped (::ffff:a.b.c.d)
    pub remote_port: u16,     // offset 24..26 : Host byte order; 0 for INGRESS (FR-1.5)
    pub local_port: u16,      // offset 26..28 : Service port for INGRESS; 0 for EGRESS (FR-1.5)
    pub protocol: u8,         // offset 28..29 : 6 = TCP, 17 = UDP
    pub direction: u8,        // offset 29..30 : 1 = INGRESS (IN), 2 = EGRESS (OUT)
    pub family: u8,           // offset 30..31 : 2 = AF_INET, 10 = AF_INET6 (after v4-mapped normalization)
    pub _pad: u8,             // offset 31..32 : Explicit alignment padding (always 0)
} // Total: 32 bytes

#[repr(C)]
#[derive(Copy, Clone)]
pub struct FlowMetrics {      // Per-window values (epoch map is drained every window)
    pub tx_bytes: u64,        // offset 0..8
    pub rx_bytes: u64,        // offset 8..16
    pub tx_packets: u64,      // offset 16..24
    pub rx_packets: u64,      // offset 24..32
    pub srtt_sum_us: u64,     // offset 32..40 : Sum of (srtt_us >> 3) samples
    pub srtt_min_us: u32,     // offset 40..44 : Valid only when srtt_samples > 0
    pub srtt_max_us: u32,     // offset 44..48 : Valid only when srtt_samples > 0
    pub srtt_samples: u32,    // offset 48..52
    pub retransmits: u32,     // offset 52..56
    pub connect_attempts: u32,  // offset 56..60
    pub connect_successes: u32, // offset 60..64
    pub connect_failures: u32,  // offset 64..68
    pub active_closes: u32,     // offset 68..72
} // Total: 72 bytes

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SockCtx {
    pub key: FlowKey,             // offset 0..32  : Direction-resolved flow key (UDP: remote fields filled per datagram)
    pub last_bytes_acked: u64,    // offset 32..40 : TCP snapshot -> tx_bytes delta
    pub last_bytes_received: u64, // offset 40..48 : TCP snapshot -> rx_bytes delta
    pub last_segs_out: u32,       // offset 48..52 : TCP snapshot -> tx_packets delta
    pub last_segs_in: u32,        // offset 52..56 : TCP snapshot -> rx_packets delta
    pub flags: u32,               // offset 56..60 : bit0 ATTEMPT_RECORDED, bit1 ZW_LOCAL_ACTIVE, bit2 ZW_REMOTE_ACTIVE
    pub _pad: u32,                // offset 60..64
} // Total: 64 bytes

#[repr(C)]
#[derive(Copy, Clone)]
pub struct PrecursorEvent {
    pub ktime_ns: u64,        // offset 0..8   : bpf_ktime_get_ns()
    pub cgroup_id: u64,       // offset 8..16  : Socket-owner cgroup id (0 if no socket)
    pub remote_ip: [u8; 16],  // offset 16..32
    pub remote_port: u16,     // offset 32..34 : Actual port (no FR-1.5 zeroing)
    pub local_port: u16,      // offset 34..36 : Actual port (no FR-1.5 zeroing)
    pub reason_code: u32,     // offset 36..40 : skb_drop_reason, positive errno, or listen-overflow code
    pub protocol: u8,         // offset 40..41 : 6 = TCP, 17 = UDP
    pub direction: u8,        // offset 41..42 : 1 = INGRESS, 2 = EGRESS
    pub signal_kind: u8,      // offset 42..43 : 1=ZeroWinLocal, 2=ZeroWinRemote, 3=SkbDrop, 4=ListenOverflow, 5=ConnectFailure
    pub family: u8,           // offset 43..44
    pub _pad: u32,            // offset 44..48
} // Total: 48 bytes

#[repr(C)]
#[derive(Copy, Clone)]
pub struct RateLimitState {
    pub last_refill_ns: u64,  // offset 0..8
    pub tokens: u32,          // offset 8..12
    pub _pad: u32,            // offset 12..16
} // Total: 16 bytes

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ReceptorCounters {
    pub ringbuf_dropped: u64,       // offset 0..8   : RingBuf::reserve failures
    pub skb_events_filtered: u64,   // offset 8..16  : kfree_skb events discarded as benign
    pub sock_ctx_misses: u64,       // offset 16..24 : SOCK_CTX get/create failures
    pub precursor_ratelimited: u64, // offset 24..32 : FR-2.5 suppressed events
} // Total: 32 bytes
```

> **Build Verification Rule:** The Go `internal/abi` package MUST include compile-time/unit assertions verifying `unsafe.Sizeof` of `FlowKey{} == 32`, `FlowMetrics{} == 72`, `SockCtx{} == 64`, `PrecursorEvent{} == 48`, `RateLimitState{} == 16`, and `ReceptorCounters{} == 32`, plus per-field `unsafe.Offsetof` checks matching the offsets above. Before kernel load, it MUST also compare these sizes against `CollectionSpec.Maps[...].KeySize` / `ValueSize` for every map in `§5.1`.

### 5.3 Epoch Harvest Protocol

Windowed min/max values cannot be derived from cumulative counters, and LRU eviction would corrupt cumulative deltas. Flow maps are therefore drained per window:

1. Every kernel update reads `FLOW_EPOCH[0] = e` and aggregates into `FLOW_STATS_e` (insert with `BPF_NOEXIST`, then update the per-CPU value in place; the first RTT sample in a window sets `srtt_min_us = srtt_max_us = sample`).

2. On each harvest tick, userspace records `window_end_mono_ns`, writes `FLOW_EPOCH[0] = 1 − e`, then drains `FLOW_STATS_e` with chunked `BPF_MAP_LOOKUP_AND_DELETE_BATCH`.

3. Per key, userspace reduces per-CPU values: sums for counters and `srtt_sum_us`, `min` of `srtt_min_us` and `max` of `srtt_max_us` over CPUs with `srtt_samples > 0`.

4. A program that read the old epoch just before the flip may write into `FLOW_STATS_e` after its drain. Such late updates are not lost; they are harvested at the next drain of that map (two windows later). This bounded misattribution is accepted.

### 5.4 Kernel Struct Portability (Userspace BTF Offset Injection)

`AC-1` requires one binary to load without kernel headers across the per-architecture target kernel matrix: `x86_64` (`5.15`, `6.1`, and `6.6+` LTS) and `arm64` (`6.6+` LTS, the first LTS release at or above the `6.4` baseline in `NFR-6`).

**Adopted read mechanism (userspace BTF offset injection):** Phase-0 measurement (`docs/phase0-gate.md`) established that the Rust/`aya-ebpf` toolchain emits zero CO-RE field relocations (`CoreRelocCount = 0` in both `receptord.bpf.o` and `receptord-gate.bpf.o`), while `cilium/ebpf` cleanly loads `aya-ebpf` map and `.BTF` sections across every tested kernel. Re-scoping to C/libbpf is therefore unnecessary, and **userspace BTF offset injection** is the adopted portability mechanism: Go resolves every required kernel struct field offset and bitfield layout from `/sys/kernel/btf/vmlinux` (`internal/kernlayout`), injects the resolved layout into the `.rodata` global `RECEPTOR_CONFIG` before load, and kernel sensors perform all kernel struct reads via `bpf_probe_read_kernel(base + offset)` (`bpf/receptord-ebpf/src/kread.rs`).

**Phase-0 gate and verification completion:**

1. **Map/program load and attach (step 1):** Verified across `x86_64` (`5.15`, `6.1`) and `arm64` (`6.8`). On `arm64 < 6.4` (`5.15`, `6.1`), ELF loading and `tp_btf` attachment pass while `fentry`/`fexit` trampoline attachment fails with `ENOTSUPP` due to missing `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, establishing the per-architecture kernel floor (`NFR-6`) and optional-group startup degradation (`FR-4.4`). Remaining matrix gap: no `x86_64 6.6+` LTS kernel and no `arm64 6.4` kernel have been tested yet (the tested `6.6+` row is `arm64 6.8` Ubuntu 24.04 GA, not an upstream LTS kernel).

2. **Field-read verification (step 2):** Reads of `sock_common`, `tcp_sock`, `sock_cgroup_data`, `kernfs_node`, `msghdr`, and `sk_buff` fields use the injected offsets above. The initial Phase-0 gate probe verified 14 of the 28 `KernelLayout` fields; field-read verification for the remaining sensor-specific fields (`sk_protocol`, `sk_err`, `tp_bytes_received`, `tp_segs_in`, `msg_namelen`, `skb_head`, `skb_network_header`, `skb_transport_header`, `sk_v6_daddr`, and the remaining precursor fields `sk_state`, `sk_ack_backlog`, `sk_max_ack_backlog`, `icsk_accept_qlen`, `skb_sk`) is completed through the privileged sensor tests across the kernel matrix (`docs/phase0-gate.md`).

## 6. Autonoma Shared Wire Contract (`proto/autonoma/v1/telemetry.proto`)

This schema is the stable contract shared across `receptord` (Data Plane) and `nucleusd` (Control Plane) inside the Autonoma platform.

```protobuf
syntax = "proto3";

package autonoma.v1;

option go_package = "github.com/your-org/autonoma/api/autonoma/v1;autonomav1";

// NucleusIngress is hosted by the nucleusd Control Plane and consumed by every receptord DaemonSet pod.
service NucleusIngress {
  rpc StreamTelemetry(stream ReceptorTelemetryBatch) returns (stream NucleusDirective);
}

enum Direction {
  DIRECTION_UNSPECIFIED = 0;
  DIRECTION_INGRESS     = 1; // Service IN  (passive server / inbound)
  DIRECTION_EGRESS      = 2; // Service OUT (active client / outbound dependency)
}

enum Protocol {
  PROTOCOL_UNSPECIFIED = 0;
  PROTOCOL_TCP         = 6;
  PROTOCOL_UDP         = 17;
}

enum Family {
  FAMILY_UNSPECIFIED = 0;
  FAMILY_IPV4        = 2;
  FAMILY_IPV6        = 10;
}

enum SignalKind {
  SIGNAL_KIND_UNSPECIFIED    = 0;
  SIGNAL_ZERO_WINDOW_LOCAL   = 1; // Local container advertised rcv_wnd == 0 (local receive backpressure)
  SIGNAL_ZERO_WINDOW_REMOTE  = 2; // Peer advertised snd_wnd == 0 (peer receive backpressure)
  SIGNAL_SKB_DROP            = 3; // Kernel kfree_skb actionable drop reason
  SIGNAL_LISTEN_OVERFLOW     = 4; // Inbound SYN / accept backlog overflow (reason 1 = accept queue, 2 = SYN queue)
  SIGNAL_CONNECT_FAILURE     = 5; // TCP connect failed; reason_code = errno (0 = aborted by application)
}

// Optional kernel-dependent capabilities active on this node.
enum Feature {
  FEATURE_UNSPECIFIED      = 0;
  FEATURE_SKB_DROP_REASON  = 1; // kfree_skb reason tracepoint (Linux >= 5.17)
  FEATURE_MEMORY_PEAK      = 2; // memory.peak (Linux >= 5.19)
  FEATURE_PSI              = 3; // cgroup PSI files readable
  FEATURE_PSI_CPU_FULL     = 4; // cgroup cpu.pressure "full" line present
}

message ReceptorTelemetryBatch {
  string receptord_version    = 1;
  string node_name            = 2;
  string kernel_release       = 3;
  uint64 sequence_no          = 4; // Unique per message, including each part of a split window

  // Unified timeline anchors: unix_ns = boot_time_unix_ns + mono_ns
  uint64 boot_time_unix_ns    = 5; // Recomputed per batch (CLOCK_REALTIME - CLOCK_MONOTONIC)
  uint64 window_start_mono_ns = 6;
  uint64 window_end_mono_ns   = 7;

  ReceptorSelfHealth self_health       = 8;
  repeated WorkloadSnapshot workloads  = 9;

  // Window splitting when the serialized batch would exceed max_batch_bytes (FR-4.1)
  uint32 window_part          = 10; // 0-based part index
  uint32 window_part_count    = 11; // Total parts for this window (1 = not split)
}

message ReceptorSelfHealth {
  uint64 ringbuf_events_dropped       = 1;
  uint64 grpc_batches_dropped         = 2;
  uint32 active_flow_entries          = 3;
  uint32 tracked_cgroups              = 4;
  uint64 skb_events_filtered          = 5;
  uint64 sock_ctx_misses              = 6;
  uint64 precursor_events_ratelimited = 7;
  uint32 flow_map_capacity            = 8; // Effective per-epoch capacity after NFR-4 budget scaling
  repeated Feature active_features    = 9;
}

message WorkloadSnapshot {
  uint64 cgroup_id        = 1; // 0 = node scope (events with no owning socket)
  string cgroup_path      = 2;

  // Resolved workload metadata (populated from cgroup / kubelet / CRI metadata)
  string namespace        = 3;
  string pod_uid          = 4;
  string pod_name         = 5;
  string container_name   = 6;
  string systemd_unit     = 7;
  string container_id     = 11;

  // Co-timestamped resource delta for endpoint <-> resource spike correlation in nucleusd
  CgroupResourceDelta resources     = 8;

  // Windowed IN and OUT TCP/UDP flow summaries (outbound endpoint list = DIRECTION_EGRESS entries)
  repeated FlowWindowRecord flows   = 9;

  // Discrete early-warning precursor events observed within [window_start_mono_ns, window_end_mono_ns]
  repeated PrecursorRecord signals  = 10;
}

message CgroupResourceDelta {
  uint64 sample_mono_ns               = 1;
  uint64 cpu_usage_delta_usec         = 2;
  uint64 cpu_throttled_delta_usec     = 3;
  uint64 cpu_nr_throttled_delta       = 4;

  uint64 memory_current_bytes         = 5;
  uint64 memory_peak_bytes            = 6;  // 0 unless FEATURE_MEMORY_PEAK
  uint64 memory_high_events_delta     = 7;
  uint64 memory_oom_events_delta      = 8;
  uint64 memory_max_events_delta      = 13;
  uint64 memory_oom_kill_events_delta = 14;

  // PSI "total" deltas; 0 unless FEATURE_PSI (and FEATURE_PSI_CPU_FULL for cpu full)
  uint64 psi_cpu_some_delta_usec      = 9;
  uint64 psi_cpu_full_delta_usec      = 15;
  uint64 psi_mem_some_delta_usec      = 10;
  uint64 psi_mem_full_delta_usec      = 11;
  uint64 psi_io_some_delta_usec       = 12;
  uint64 psi_io_full_delta_usec       = 16;
}

message FlowWindowRecord {
  Direction direction    = 1;
  Protocol  protocol     = 2;
  Family    family       = 3;
  bytes     remote_ip    = 4; // 4 bytes for IPv4, 16 bytes for IPv6
  uint32    remote_port  = 5; // 0 for INGRESS (peer ephemeral ports aggregated)
  uint32    local_port   = 6; // Service port for INGRESS; 0 for EGRESS (client ephemeral ports aggregated)

  // Per-window counters (drained epoch map, reduced across CPUs; §5.3)
  uint64 tx_bytes          = 7;
  uint64 rx_bytes          = 8;
  uint64 tx_packets        = 9;
  uint64 rx_packets        = 10;
  uint32 connect_successes = 11;
  uint32 connect_failures  = 12;
  uint32 connect_attempts  = 18;
  uint32 active_closes     = 19;

  // TCP transport health (0 when protocol == PROTOCOL_UDP; min/max valid only when srtt_samples > 0)
  uint64 srtt_sum_us     = 13;
  uint32 srtt_min_us     = 14;
  uint32 srtt_max_us     = 15;
  uint32 srtt_samples    = 16;
  uint32 retransmits     = 17;
}

message PrecursorRecord {
  uint64     mono_ns     = 1;
  SignalKind kind        = 2;
  Direction  direction   = 3;
  Protocol   protocol    = 4;
  Family     family      = 5;
  bytes      remote_ip   = 6;
  uint32     remote_port = 7;
  uint32     local_port  = 8;
  uint32     reason_code = 9; // skb_drop_reason (kernel-specific, see FR-2.3), positive errno, or listen-overflow code
}

message NucleusDirective {
  uint64 ack_sequence_no                 = 1;
  uint32 flush_interval_ms               = 2; // Passive harvest cadence (100..10000 ms, clamped)
  repeated string exclude_namespaces     = 3; // e.g., ["kube-system"] if configured by operator
  repeated string include_namespaces     = 4; // Empty = all; exclusion wins
  repeated string include_cgroup_prefixes = 5; // Empty = all; exclusion wins
  repeated string exclude_cgroup_prefixes = 6;

  // Reserved for Milestone 2 Autonomic Reflex / "Stop-and-Go" Endpoint Gating directives from nucleusd
  reserved 10 to 29;
}
```

## 7. Kernel Hook Design Matrix

Ownership for every hook is the socket-owner cgroup ID read from `sk->sk_cgrp_data.cgroup->kn->id` (`NFR-5`).

| Requirement | Hook Type & Target | Socket Source | Operation |
| ----- | ----- | ----- | ----- |
| **TCP lifecycle, direction & connect accounting** | `tp_btf/inet_sock_set_state` (TCP only) | `sk` argument | `CLOSE→SYN_SENT`: create `SOCK_CTX` (`EGRESS`), set `ATTEMPT_RECORDED`, `connect_attempts++`. `SYN_SENT→ESTABLISHED`: `connect_successes++`. `SYN_SENT→CLOSE`: `connect_failures++`, emit `SIGNAL_CONNECT_FAILURE` (`sk->sk_err`). `SYN_RECV→ESTABLISHED`: create `SOCK_CTX` (`INGRESS`). `ESTABLISHED→FIN_WAIT1`: `active_closes++`. `→CLOSE`: final counter snapshot flush, delete `SOCK_CTX`. |
| **TCP synchronous connect errors** | `fexit/tcp_v4_connect`, `fexit/tcp_v6_connect` (v4-mapped skipped in v6) | `sk` argument; destination from `uaddr` | If `ret < 0` and `ATTEMPT_RECORDED` is unset: `connect_attempts++`, `connect_failures++`, emit `SIGNAL_CONNECT_FAILURE` (`-ret`). |
| **TCP volume, RTT & Zero-Window** | `tp_btf/tcp_probe`, `fexit/tcp_sendmsg` | `sk` argument | Lazily create `SOCK_CTX` for mid-life sockets (`FR-1.2` rule 2). Add `tcp_sock` cumulative-counter deltas to `FLOW_STATS_e`. At `tcp_probe` only: aggregate `srtt_us >> 3`, and run zero-window edge detection on `rcv_wnd` / `snd_wnd` → `PRECURSOR_EVENTS`. |
| **TCP retransmits** | `tp_btf/tcp_retransmit_skb` | `sk` argument | `retransmits++` on the socket's `SOCK_CTX` key. |
| **UDP outbound & inbound** | `fentry/udp_sendmsg`, `fentry/udpv6_sendmsg` (v4-mapped skipped), `fentry/skb_consume_udp` | `sk` argument | Direction per `FR-1.2` rule 2. Send: destination from `msg->msg_name` (unconnected `sendto`) else `sk` peer (connected); `tx_bytes += len`, `tx_packets++`. Receive: peer source IP/port from the `skb` IP/UDP headers; `rx_bytes += len`, `rx_packets++`. |
| **Listen overflow** | `fentry/tcp_conn_request`, `fexit/tcp_v4_syn_recv_sock`, `fexit/tcp_v6_syn_recv_sock` (IPv4 `skb` skipped in v6) | Listener `sk` argument | Evaluate accept/request queue occupancy as described in `FR-2.2`; emit `SIGNAL_LISTEN_OVERFLOW` with `reason_code` `1` or `2`. |
| **Silent packet drops** | `tp_btf/kfree_skb` (only when `FEATURE_SKB_DROP_REASON`) | `skb->sk` (may be `NULL` → cgroup `0`) | Look up `reason` in `DROP_REASON_FILTER`; miss → `skb_events_filtered++`. Hit → rate limit (`FR-2.5`) → emit `SIGNAL_SKB_DROP`. |

All precursor emissions pass through the `FR-2.5` rate limiter before `RingBuf::reserve`.

## 8. Milestone 1 Verification & Acceptance Criteria

1. **AC-1 (ABI & Verifier Clean Load):** `receptord` loads all Rust-compiled eBPF programs via `cilium/ebpf` with zero verifier warnings without requiring kernel headers on the target node (via userspace BTF offset injection, `§5.4`) across the per-architecture kernel matrix: `x86_64` (`5.15`, `6.1`, and `6.6+` LTS) and `arm64` (`6.6+` LTS). Remaining verification gap: no `x86_64 6.6+` LTS kernel and no `arm64 6.4` kernel have been tested yet (the current `6.6+` matrix row is `arm64 6.8`). On `5.15` (`x86_64`), `FEATURE_SKB_DROP_REASON` is correctly reported absent and all other features load. On `arm64 < 6.4`, optional trampoline sensor groups degrade gracefully with a startup warning while required `tp_btf` sensors remain active (`FR-4.4`, `NFR-6`). The `NFR-1` ELF whitelist check passes in CI.

2. **AC-2 (Complete TCP + UDP Outbound Endpoint Discovery):** In an automated integration test where a container executes:

   * Outbound HTTPS (`TCP/443`) to an external IP,

   * Outbound PostgreSQL (`TCP/5432`) to a cluster IP that refuses connection (`ECONNREFUSED`) via a non-blocking `connect()`,

   * Outbound unconnected DNS lookup (`UDP/53`) via `sendto()`,
     `receptord` streams all three distinct `(DIRECTION_EGRESS, protocol, remote_ip, remote_port)` records to `nucleusd` under that container's `WorkloadSnapshot` within one `flush_interval_ms`. The `TCP/5432` record has `connect_attempts ≥ 1` and `connect_failures ≥ 1`, with a matching `SIGNAL_CONNECT_FAILURE` (`reason_code = 111`). The DNS reply is counted in the `UDP/53` record's `rx_bytes`, and no `INGRESS` record is produced for it.

3. **AC-3 (Endpoint-to-Resource-Spike Timeline Correlation):** When a container receives an `INGRESS` burst or makes an `EGRESS` call followed within `100ms` by a `200 MiB` memory allocation and CPU throttle event, the emitted `WorkloadSnapshot` contains both the `FlowWindowRecord` delta and the `CgroupResourceDelta` (`memory_current_bytes`, `cpu_throttled_delta_usec`, `psi_*`) stamped on a consistent `CLOCK_MONOTONIC` axis for `nucleusd` correlation.

4. **AC-4 (Zero-Impact Benchmark & Latency Invariance):** Under a `wrk2` / `iperf3` benchmark driving `50,000` RPS on a monitored pod, enabling `receptord` introduces `< 1.5%` p99 application latency delta and consumes `< 2%` of 1 vCPU and `< 96 MiB` RSS. A concurrent drop storm (e.g., `≥ 1M` netfilter drops/s) keeps `receptord` within the same CPU budget, with `precursor_events_ratelimited` increasing.

5. **AC-5 (`nucleusd` Disconnect & Hard-Kill Safety):**

   * Blocking the `nucleusd` gRPC port for `15` minutes produces zero memory leak in `receptord` (bounded ring queue overwrites oldest batches and increments `grpc_batches_dropped`).

   * Executing `kill -9` on `receptord` under active traffic drops `0` application requests and leaves `0` orphaned BPF programs in `bpftool prog show` and `0` orphaned maps in `bpftool map show`.

## Appendix A: Revision Log

### `r3`, December 25, 2026

Applies the five Phase-0 gate amendments from `docs/phase0-gate.md`:

| # | Amendment / Area | Resolution in `r3` |
| ----- | ----- | ----- |
| 1 | `NFR-6` kernel baseline on `arm64` | Updated kernel baseline to `>= 5.15` on `x86_64` and `>= 6.4` on `arm64`, explaining that `arm64` `fentry`/`fexit` trampolines require `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS` (added in Linux `6.4`; measured: `arm64 5.15` and `6.1` fail with `ENOTSUPP`, `arm64 6.8` passes). |
| 2 | `AC-1` and `§5.4` verification kernel matrix | Made the target kernel list per-architecture: `x86_64` (`5.15`, `6.1`, `6.6+` LTS) and `arm64` (`6.6+` LTS), explicitly noting the remaining verification gap (no `x86_64 6.6+` LTS or `arm64 6.4` kernel tested yet). |
| 3 | `NFR-6` / `FR-4` startup behavior on `arm64 < 6.4` | Added `FR-4.4` and updated `NFR-6`: `tp_btf` sensors are required, `fentry`/`fexit` trampoline sensors load as optional groups that degrade gracefully with a startup warning and omitted telemetry on `ENOTSUPP`, and any unsupported required hook fails fast with a clear message naming the kernel floor. |
| 4 | `§5.4` step 2 field-read completion | Recorded that field-read verification for sensor-specific fields beyond the initial Phase-0 gate probe (`sk_state`, `sk_ack_backlog`, `sk_max_ack_backlog`, `icsk_accept_qlen`, `skb_sk`, and the TCP/UDP sensor fields) is completed through the privileged sensor tests across the kernel matrix. |
| 5 | `§5.4` adopted kernel-struct read mechanism | Adopted **userspace BTF offset injection** (`internal/kernlayout` -> `.rodata` `RECEPTOR_CONFIG` -> `kread.rs`) based on Phase-0 measurement (`CoreRelocCount = 0` from Rust/`aya-ebpf`), replacing tentative CO-RE hedging in `§5.1`, `§5.4`, and `AC-1`. |

### `r2`, December 25, 2026

| # | Issue in `r1` | Resolution in `r2` |
| ----- | ----- | ----- |
| 1 | `FR-1.4` required `connect_attempts` / `active_closes`; ABI and proto lacked them | Added to `FlowMetrics` (now `72 B`) and `FlowWindowRecord` (fields `18`, `19`); renamed `connect_ok`/`connect_err` → `connect_successes`/`connect_failures` (field numbers kept). |
| 2 | `FR-3.2` memory/PSI fields missing from proto | Added `memory_max_events_delta`, `memory_oom_kill_events_delta`, `psi_cpu_full_delta_usec`, `psi_io_full_delta_usec`; unsupported values signalled via `Feature`. |
| 3 | `container_id` missing from `WorkloadSnapshot` | Added field `11`. |
| 4 | `FR-4.2` inclusion filters absent from proto | Added `include_namespaces`, `include_cgroup_prefixes`, `exclude_cgroup_prefixes`; precedence defined. |
| 5 | Self-health counters not on the wire | Added `skb_events_filtered`, `sock_ctx_misses`, `precursor_events_ratelimited`, `flow_map_capacity`, `active_features`. |
| 6 | 16 MiB / 64 batches (256 KiB) incompatible with full-window batches | `max_batch_bytes` cap with window splitting (`window_part`, `window_part_count`). |
| 7 | `kfree_skb` drop reasons do not exist on 5.15; numeric reason filtering unstable | `FR-2.3` gated to `>= 5.17` via BTF probe; reasons resolved from BTF into `DROP_REASON_FILTER`. |
| 8 | `fexit:tcp_v4_connect` cannot see async `ECONNREFUSED` | Connect accounting moved to `inet_sock_set_state`; `fexit` retained for synchronous errors; new `SIGNAL_CONNECT_FAILURE`. |
| 9 | `bpf_sk_cgroup_id()` / `bpf_get_current_cgroup_id()` unsuitable in tracing / softirq hooks | Ownership read from `sk->sk_cgrp_data.cgroup->kn->id` in every hook. |
| 10 | `srtt_us` is stored ×8 | `FR-2.1` mandates `srtt_us >> 3`. |
| 11 | Rust/`aya` CO-RE and `cilium/ebpf` interoperability unproven | `§5.4` Phase-0 gate with defined fallback (userspace offset injection) and escalation path. |
| 12 | Windowed min/max impossible from cumulative counters; LRU eviction breaks deltas | Double-buffered epoch maps and drain protocol (`§5.3`). |
| 13 | Direction of rx/tx on established sockets and UDP replies undefined | `SOCK_CTX` socket storage plus deterministic classification rules (`FR-1.2`). |
| 14 | Per-peer ephemeral ports explode `INGRESS` key cardinality | `FR-1.5` zeroing rules. |
| 15 | Per-CPU flow map memory unbounded by CPU count; userspace drain could exceed RSS | `NFR-4` memory budget formula, effective capacity reporting, chunked drains, memcg sizing note. |
| 16 | Pod-local `/sys/fs/cgroup` is namespaced | `§2.3` host cgroup hierarchy requirement. |
| 17 | `sock_ops` needs `bpf_sock_ops_cb_flags_set` (socket mutation), root cgroup attach, and `CAP_NET_ADMIN` | `sock_ops` replaced by `tp_btf` hooks (`inet_sock_set_state`, `tcp_probe`); `SOCK_OPS` and mutating helpers added to the `NFR-1` forbidden list; `CAP_NET_ADMIN` dropped. |
| - | Drop storms could exhaust the userspace CPU budget | `FR-2.5` per-CPU precursor rate limiting. |
| - | Double counting through IPv6 → IPv4 delegation | `FR-1.1` v4-mapped de-duplication rule. |
