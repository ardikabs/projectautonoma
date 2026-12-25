# Telemetry

This page explains what `receptord` collects, where each metric and precursor
signal originates in the kernel or cgroup filesystem, and how `nucleusd`
aggregates those records. Field names match the wire contract in
`proto/autonoma/v1/telemetry.proto`, with differences in `nucleusd`'s JSON
responses noted where relevant (see [HTTP API](reference/api.md)).

## Windows and timestamps

`receptord` harvests once per flush interval, which defaults to 500 ms and is
clamped between 100 ms and 10 s (see
[Configuration](reference/configuration.md#flush-interval)). Each window spans
`[window_start_mono_ns, window_end_mono_ns]` with no gaps between consecutive
windows. Every window emits at least one batch, even when no workload had
traffic, so `receptord` self-health still reaches `nucleusd`.

All kernel and batch timestamps use `CLOCK_MONOTONIC` nanoseconds:
`bpf_ktime_get_ns()` inside eBPF programs and `clock_gettime(CLOCK_MONOTONIC)`
in Go. To translate monotonic timestamps into wall time, `receptord` computes
`boot_time_unix_ns = CLOCK_REALTIME - CLOCK_MONOTONIC` on every batch so an NTP
step shows up immediately in the next batch (`unix_ns = boot_time_unix_ns +
mono_ns`, or 0 if a clock read fails). `nucleusd` uses `boot_time_unix_ns` to
format each signal's `time`, while its own `first_seen` and `last_seen` fields
come from `nucleusd`'s wall clock at ingest.

Resource samples stamp `sample_mono_ns` with the batch's window end rather than
the exact microsecond the cgroup files were read.

## Flow records

Each `FlowWindowRecord` describes one `FlowKey` during one harvest window. A
`FlowKey` consists of `(cgroup_id, remote_ip, remote_port, local_port,
protocol, direction, family)`.

### Per-window deltas

The kernel programs accumulate counters into the active epoch map, and
userspace drains and clears the previous epoch map on every tick. Because of
this epoch flip, every record reflects only what happened in that single
window, and idle flows emit no record. `nucleusd` sums incoming deltas into
cumulative per-endpoint totals for as long as it remembers the endpoint.

If a kernel sensor reads the old epoch right before a flip, its update lands in
that map and appears two windows later when the map is harvested again.

### TCP volume

TCP byte and segment counts are deltas of the socket's cumulative `tcp_sock`
counters relative to snapshots stored in `SOCK_CTX`:

| Field | Kernel counter | Meaning |
| --- | --- | --- |
| `tx_bytes` | `bytes_acked` | Bytes acknowledged by the peer, not bytes written by the application. |
| `rx_bytes` | `bytes_received` | Bytes received in sequence. |
| `tx_packets` | `segs_out` | Segments sent, as counted by the kernel. |
| `rx_packets` | `segs_in` | Segments received, as counted by the kernel. |

Snapshots advance on every `tcp_probe` (each segment received while
established), on `fexit/tcp_sendmsg` (an optional trampoline sensor that keeps
send-heavy flows up to date when few segments arrive), and on the final
transition to `TCP_CLOSE`. Because `tx_bytes` tracks `bytes_acked`, data sent
at the tail of one window appears in the window its acknowledgement arrives. A
socket first observed mid-life initializes its snapshots from the socket's
current counters so prior history is never counted.

### UDP volume

| Field | Source |
| --- | --- |
| `tx_bytes` | The `len` argument of `udp_sendmsg` or `udpv6_sendmsg` on entry. |
| `tx_packets` | 1 per `sendmsg` call. |
| `rx_bytes` | The `len` argument of `skb_consume_udp` (bytes delivered to the application). |
| `rx_packets` | 1 per delivered datagram. |

For sends, the sensor reads the peer from `msg_name` when the caller supplies
an address (unconnected `sendto`) and falls back to the socket's connected
peer. For receives, it extracts the source IP and UDP source port from the
packet headers. `MSG_PEEK` reads pass a negative `len` and are skipped until
the application consumes the datagram.

### RTT

`receptord` samples smoothed round-trip time for TCP sockets inside
`tcp_probe`:

| Field | Meaning |
| --- | --- |
| `srtt_sum_us` | Sum of samples in the window. Each sample is `tcp_sock.srtt_us >> 3` in microseconds (the kernel stores it scaled by 8). Zero values (no RTT measured yet) are ignored. |
| `srtt_samples` | Number of non-zero samples collected. |
| `srtt_min_us`, `srtt_max_us` | Minimum and maximum sample in the window across CPUs that recorded samples; valid only when `srtt_samples > 0`. |

All four fields are 0 for UDP. `nucleusd` exposes `srtt_avg_us`, computed as
cumulative `srtt_sum_us` divided by cumulative `srtt_samples`.

### Connect counters

TCP lifecycle transitions come from `inet_sock_set_state`, supplemented by the
optional `fexit/tcp_v4_connect` and `fexit/tcp_v6_connect` sensors for
synchronous failures:

| Field | Trigger |
| --- | --- |
| `connect_attempts` | `CLOSE -> SYN_SENT`, plus synchronous `connect()` errors that fail before entering `SYN_SENT`. |
| `connect_successes` | `SYN_SENT -> ESTABLISHED`. |
| `connect_failures` | `SYN_SENT -> CLOSE`, plus synchronous `connect()` errors. Both paths also emit `SIGNAL_CONNECT_FAILURE`. |
| `active_closes` | `ESTABLISHED -> FIN_WAIT1` (the local side initiated the close). |

A socket already in `SYN_SENT` when `receptord` loads counts its eventual
success or failure without an earlier attempt. A socket already in
`ESTABLISHED` counts neither.

### Retransmits

The required `tp_btf/tcp_retransmit_skb` sensor (`tcp_retransmit`) increments
`retransmits` by 1 for each retransmitted TCP segment on the socket. `nucleusd`
aggregates those per-window deltas into the endpoint's `retransmits` total. For
UDP flows, `retransmits` is always 0.

## Direction, port zeroing, and address normalization

`receptord` determines direction once per socket according to the rules in
[Architecture](developer-guide/architecture.md#direction-rules).

To keep the number of flow keys bounded, the kernel sensors zero out ephemeral
ports before inserting into the flow map:

| Direction | `remote_port` | `local_port` |
| --- | --- | --- |
| `EGRESS` (outbound) | Peer port | 0 (collapses all ephemeral client ports to the same peer into one key) |
| `INGRESS` (inbound) | 0 (collapses all peer ephemeral ports into one key) | Local service port |

Precursor signals retain the actual socket ports instead of zeroing them.

Inside kernel flow keys, IPv4 addresses are stored in IPv4-mapped IPv6 form
(`::ffff:a.b.c.d`) with `family = 2` (`AF_INET`). Dual-stack `AF_INET6` sockets
talking to IPv4 peers are normalized the same way. On the wire, `remote_ip` is
4 bytes for `FAMILY_IPV4` and 16 bytes for `FAMILY_IPV6`, and `nucleusd`
formats IPv4 as dotted quads regardless of how the address arrived so both
socket types merge into one endpoint record.

Dual-stack sends and handshakes are deduplicated in the kernel: `udpv6_sendmsg`,
`tcp_v6_connect`, and `tcp_v6_syn_recv` skip IPv4-mapped destinations that the
kernel delegates to their IPv4 counterparts so each event is counted once.

Every flow and signal records `cgroup_id` from the socket owner
(`sk->sk_cgrp_data.cgroup->kn->id`), never from the interrupted task. Sockets
whose cgroup pointer cannot be read fall back to `cgroup_id = 0`, which
represents node scope.

## Precursor signals

Each `PrecursorRecord` represents a single transport anomaly event pushed
through the `PRECURSOR_EVENTS` ring buffer and grouped under its owning
`cgroup_id`:

| Kind | Sensor | `reason_code` |
| --- | --- | --- |
| `SIGNAL_CONNECT_FAILURE` | `tcp_set_state` (`SYN_SENT -> CLOSE`) and optional `tcp_v4_connect` / `tcp_v6_connect` (`fexit`) | Positive errno (`sk_err` on async failures, or `abs(ret)` on synchronous errors, such as 111 `ECONNREFUSED` or 110 `ETIMEDOUT`); 0 if the application closed the socket before handshake completion. |
| `SIGNAL_ZERO_WINDOW_LOCAL` | `tcp_probe` (edge trigger when `rcv_wnd` drops to 0) | 0 |
| `SIGNAL_ZERO_WINDOW_REMOTE` | `tcp_probe` (edge trigger when `snd_wnd` drops to 0) | 0 |
| `SIGNAL_SKB_DROP` | `skb_drop` (`tp_btf/kfree_skb`, Linux >= 5.17 only) | Numeric kernel `enum skb_drop_reason` code, filtered through `DROP_REASON_FILTER`. |
| `SIGNAL_LISTEN_OVERFLOW` | Optional `tcp_conn_req` (`fentry`), `tcp_v4_syn_recv`, and `tcp_v6_syn_recv` (`fexit`) | `1` for accept-queue overflow, `2` for SYN-queue overflow. |

Benign `kfree_skb` drop reasons (`SKB_NOT_DROPPED_YET`, `SKB_CONSUMED`,
`SKB_DROP_REASON_NOT_SPECIFIED`, `SKB_DROP_REASON_SOCKET_CLOSE`) are omitted
from `DROP_REASON_FILTER` so the kernel discards them immediately and counts
them in `skb_events_filtered` without consuming rate-limit tokens.

All precursor signals pass through a per-CPU token bucket in
`PRECURSOR_RATELIMIT` before reserving space in the 512 KiB ring buffer. By
default each CPU refills at 2,000 events/s (`--ratelimit-rate`) with a burst of
256 (`--ratelimit-burst`). Rate-limited events increment
`precursor_events_ratelimited`; events that pass the bucket but cannot reserve
space in the ring buffer increment `ringbuf_events_dropped`.

## Resource deltas

For every workload in a batch whose cgroup directory `receptord` resolved,
`receptord` reads the cgroup v2 accounting files and attaches a
`CgroupResourceDelta`:

| Field | Kind | Source |
| --- | --- | --- |
| `cpu_usage_delta_usec`, `cpu_throttled_delta_usec`, `cpu_nr_throttled_delta` | Delta | `cpu.stat` (`usage_usec`, `throttled_usec`, `nr_throttled`) |
| `memory_current_bytes` | Instantaneous | `memory.current` |
| `memory_peak_bytes` | Instantaneous | `memory.peak` (0 when absent) |
| `memory_high_events_delta`, `memory_max_events_delta`, `memory_oom_events_delta`, `memory_oom_kill_events_delta` | Delta | `memory.events` (`high`, `max`, `oom`, `oom_kill`) |
| `psi_cpu_some_delta_usec`, `psi_cpu_full_delta_usec`, `psi_mem_some_delta_usec`, `psi_mem_full_delta_usec`, `psi_io_some_delta_usec`, `psi_io_full_delta_usec` | Delta | `total=` from the `some` and `full` lines of `cpu.pressure`, `memory.pressure`, and `io.pressure` |

Resource deltas are always computed over a single window
(`internal/batch/builder.go`, `internal/cgroups/resources.go`). Every cgroup
seen within the last 120 windows (60 s at the default 500 ms interval) is
re-sampled on every tick even when it has no network activity, keeping its
baseline exactly one window old.

The first window a cgroup appears only records its baseline, so `resources` is
`null` in the JSON API. The same happens after a read error or after a cgroup
goes quiet for 120 windows and its baseline is evicted. A `WorkloadSnapshot` is
only emitted in windows where the cgroup had flows or precursor events, and
`nucleusd` retains the most recent `resources` object it received rather than
clearing it while the workload is idle.

If a counter moves backwards (for example when a cgroup is recreated), the
delta clamps to 0 instead of wrapping. `cpu.stat` is mandatory for a valid
sample; every other file is optional and reports 0 when missing. Memory event
deltas require `memory.events` in both samples, PSI deltas require all three
pressure files with a `some` line in both samples, and `psi_cpu_full_delta_usec`
also requires a `full` line in both samples. Workloads at `cgroup_id = 0` or
with an unresolved directory carry no `resources`.

### Feature flags

`ReceptorSelfHealth.active_features` reports which optional kernel and cgroup
capabilities are active:

| Feature | Set when |
| --- | --- |
| `FEATURE_SKB_DROP_REASON` | Kernel BTF confirms a 4-argument `kfree_skb` tracepoint (Linux >= 5.17) and `skb_drop` attaches at startup. |
| `FEATURE_MEMORY_PEAK` | At least one sampled cgroup in the previous window had a readable `memory.peak` (Linux >= 5.19). |
| `FEATURE_PSI` | At least one sampled cgroup in the previous window had all three pressure files with a `some` line. |
| `FEATURE_PSI_CPU_FULL` | At least one sampled cgroup in the previous window had a `full` line in `cpu.pressure`. |

The three cgroup-derived flags lag by one window and drop out after a window in
which no resolved cgroup was sampled (including the first batch).

> **Note on SRS alignment:** [docs/SRS.md](../SRS.md) describes probing all
> feature flags from BTF at startup. In this implementation,
> `FEATURE_SKB_DROP_REASON` is probed from BTF at startup, while the cgroup
> memory-peak and PSI flags are detected from the files actually read per
> window.

## Self-health

`receptord` copies `ReceptorSelfHealth` into every batch of a window, and
`nucleusd` stores the latest copy per node:

| Field | Kind | Meaning |
| --- | --- | --- |
| `ringbuf_events_dropped` | Cumulative since load | Events the kernel could not reserve in `PRECURSOR_EVENTS`, plus events lost in userspace when the 4,096-event buffer filled or a record failed to decode. |
| `grpc_batches_dropped` | Cumulative since start | Batches overwritten in the 64-batch queue while `nucleusd` was unreachable. Batches already handed to gRPC when a stream breaks are lost without incrementing this counter. |
| `sock_ctx_misses` | Cumulative since load | Failures allocating per-socket `SOCK_CTX` storage. |
| `skb_events_filtered` | Cumulative since load | Benign `kfree_skb` drops discarded in-kernel because their reason was not in `DROP_REASON_FILTER`. |
| `precursor_events_ratelimited` | Cumulative since load | Precursor events suppressed by the per-CPU token bucket before ring buffer reservation. |
| `active_flow_entries` | Current window | Number of flow records drained in this window. |
| `tracked_cgroups` | Current window | Distinct `cgroup_id` values present in this window's flows and events. |
| `flow_map_capacity` | Fixed | Effective per-epoch entries of each flow map after memory-budget scaling. |
| `active_features` | Startup + previous window | Active capability flags (see [Feature flags](#feature-flags)). |

Because cumulative counters reset to 0 whenever `receptord` restarts,
`nucleusd` exports them as Prometheus gauges rather than counters
([Metrics](reference/metrics.md)).

## Workload metadata and filtering

`receptord` parses `cgroup_path`, `pod_uid`, `container_id`, and `systemd_unit`
from the cgroup v2 directory path (tracked via Linux `inotify` with a throttled
rescan fallback), and resolves `namespace`, `pod_name`, and `container_name`
from its node-scoped pod informer. An unresolved cgroup still emits a snapshot
carrying its `cgroup_id`.

Before sampling resources or serializing a batch, `receptord` applies any
workload filters sent in `nucleusd`'s directive: `include_namespaces`,
`exclude_namespaces`, `include_cgroup_prefixes`, and `exclude_cgroup_prefixes`.
Exclusions always override inclusions. Empty include lists match everything;
non-empty include lists drop workloads that lack the corresponding resolved
namespace or cgroup path (including node-scope `cgroup_id = 0`). Currently
`nucleusd` sends only `flush_interval_ms` in its startup directive, so all four
filter lists stay empty by default.

## Known limits

### Socket and protocol edge cases

For an outbound TCP client that did not `bind()` an explicit local port,
`SIGNAL_CONNECT_FAILURE` reports `local_port = 0` on asynchronous failures.
The kernel's `inet_put_port()` clears `inet_num` before the `TCP_CLOSE`
tracepoint fires, and `KernelLayout` does not currently read `inet_sport`. The
peer IP, peer port, and errno are unaffected.

UDP transmissions are counted at `udp_sendmsg` / `udpv6_sendmsg` entry. Sends
that later fail inside the kernel (such as `EAGAIN` or `EMSGSIZE`) still
increment the transmit counters; only invalid destination addresses are
filtered out. Under `UDP_CORK` or `MSG_MORE`, each `sendmsg` call counts as one
packet, continuation calls on unconnected corked sockets carry no address and
are skipped, and a `UDP_SEGMENT` (GSO) call counts as one packet.

On clusters using Cilium's socket-level load balancer, a cgroup `sendmsg` hook
rewrites the destination of unconnected UDP packets after `fentry` runs. That
causes `tx_*` to record against the Service VIP while replies record `rx_*`
against the backend IP as a second flow. We have not tested Cilium here; k3s
uses kube-proxy.

### Platform and capacity limits

On arm64 kernels older than 6.4, the kernel rejects BPF `fentry`/`fexit`
trampolines. `receptord` skips all nine optional trampoline sensors (UDP volume,
synchronous `connect()` failures, `tcp_sendmsg` counter snapshots, and
listen-queue overflows) and runs with the four `tp_btf` sensors only. See
[Operating](user-guide/operating.md#degraded-mode-on-arm64-kernels-older-than-64).

In k3d, the node itself is a container sharing the Docker VM's kernel, so the
sensors also see sockets owned by `dockerd`, `docker-proxy`, and sibling
containers outside the node's cgroup hierarchy. Those sockets appear as
workloads with only a `cgroup_id` and no metadata or resources.

The two epoch flow maps are LRU maps: if a single window generates more active
flows than `flow_map_capacity`, the kernel evicts the least recently used
entries and drops their counts for that window. Similarly, any TCP socket that
fails `SOCK_CTX` allocation (counted in `sock_ctx_misses`) produces no byte,
segment, RTT, or zero-window data until storage allocation succeeds.

When `receptord` exits or is killed, the in-progress harvest window and any
batches waiting in the 64-batch outbound queue are lost.
