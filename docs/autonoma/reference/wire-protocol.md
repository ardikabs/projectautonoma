# Wire protocol (autonoma.v1)

The wire contract is defined in `proto/autonoma/v1/telemetry.proto` under Protobuf package `autonoma.v1` and compiled into Go package `github.com/ardikabs/projectautonoma/api/autonoma/v1` with `make proto`. `api/autonoma/v1/contract_test.go` pins every field number, enum value, and reserved tag range.

> **Differs from SRS:** SRS §6 shows `option go_package = "github.com/your-org/autonoma/api/autonoma/v1;autonomav1"`; the repository uses its own Go module path. Everything else in the `.proto` matches SRS §6.

## Service

```
service NucleusIngress {
  rpc StreamTelemetry(stream ReceptorTelemetryBatch) returns (stream NucleusDirective);
}
```

`nucleusd` serves `NucleusIngress` on `--grpc-listen` (default `:7443`) using mutually authenticated TLS 1.3 (`--tls-ca`, `--tls-cert`, `--tls-key`, the default Kubernetes deployment in `deploy/k8s/base/`) or plaintext when both sides explicitly pass `--insecure` (used in `deploy/k8s/overlays/insecure/`). Each `receptord` maintains one bidirectional stream.

### Stream lifecycle

1. `receptord` dials a fresh connection per session (keeping reconnect pacing in its own backoff loop instead of gRPC's channel backoff) and opens `StreamTelemetry`.
2. `nucleusd` immediately sends one settings directive: `{flush_interval_ms: <--flush-interval in ms>}`.
3. `receptord` sends batches from its bounded queue as they are built, one message per batch.
4. `nucleusd` answers every batch with `{ack_sequence_no: <the batch's sequence_no>}` and no other fields.
5. When the stream fails, `receptord` pushes a batch whose `Send` failed back to the head of the queue, waits with exponential backoff (500 ms doubling to 30 s, reset after any session that sent or received a message), and reconnects.

Keepalive settings: `receptord` pings every 30 s with a 10 s timeout, even without an active stream. `nucleusd` accepts client pings at most every 20 s (`PermitWithoutStream`), pings an idle connection every 60 s, and drops it 20 s after an unanswered ping.

**Delivery is at most once.** `receptord` ignores `ack_sequence_no`: a batch counts as delivered once `Send` accepts it, and nothing is resent. Batches sitting in gRPC's internal buffers when a stream breaks are lost without being counted, and `nucleusd` performs no duplicate detection.

## Enums

| Enum | Values |
| --- | --- |
| `Direction` | `DIRECTION_UNSPECIFIED = 0`, `DIRECTION_INGRESS = 1` (service IN), `DIRECTION_EGRESS = 2` (service OUT) |
| `Protocol` | `PROTOCOL_UNSPECIFIED = 0`, `PROTOCOL_TCP = 6`, `PROTOCOL_UDP = 17` |
| `Family` | `FAMILY_UNSPECIFIED = 0`, `FAMILY_IPV4 = 2`, `FAMILY_IPV6 = 10` |
| `SignalKind` | `SIGNAL_KIND_UNSPECIFIED = 0`, `SIGNAL_ZERO_WINDOW_LOCAL = 1`, `SIGNAL_ZERO_WINDOW_REMOTE = 2`, `SIGNAL_SKB_DROP = 3`, `SIGNAL_LISTEN_OVERFLOW = 4`, `SIGNAL_CONNECT_FAILURE = 5` |
| `Feature` | `FEATURE_UNSPECIFIED = 0`, `FEATURE_SKB_DROP_REASON = 1`, `FEATURE_MEMORY_PEAK = 2`, `FEATURE_PSI = 3`, `FEATURE_PSI_CPU_FULL = 4` |

`receptord` produces all five concrete `SignalKind` values and reports `FEATURE_SKB_DROP_REASON` whenever `skb_drop` attaches on a kernel whose `kfree_skb` tracepoint includes a reason argument (Linux >= 5.17). Any unknown kernel signal kind is sent as `SIGNAL_KIND_UNSPECIFIED`.

## ReceptorTelemetryBatch

| # | Field | Type | Meaning |
| --- | --- | --- | --- |
| 1 | `receptord_version` | string | Build version, `dev` by default. |
| 2 | `node_name` | string | `--node-name`. |
| 3 | `kernel_release` | string | `uname -r`. |
| 4 | `sequence_no` | uint64 | Starts at 1 per `receptord` process and increases by 1 per message, including each part of a split window. |
| 5 | `boot_time_unix_ns` | uint64 | `CLOCK_REALTIME - CLOCK_MONOTONIC`, read per message. |
| 6 | `window_start_mono_ns` | uint64 | Window start, `CLOCK_MONOTONIC`. |
| 7 | `window_end_mono_ns` | uint64 | Window end, `CLOCK_MONOTONIC`. |
| 8 | `self_health` | `ReceptorSelfHealth` | Copied into every part of the window. |
| 9 | `workloads` | repeated `WorkloadSnapshot` | One per cgroup with flows or events in the window, sorted by cgroup ID. |
| 10 | `window_part` | uint32 | 0-based part index. |
| 11 | `window_part_count` | uint32 | Total parts in this window (`1` when not split). |

### Split batches

A serialized batch must not exceed `max_batch_bytes` (256 KiB, `batch.DefaultMaxBytes`). When a window would exceed the cap, `batch.Builder` splits it:

- Every part shares the window bounds and self-health, gets its own `sequence_no`, and sets `window_part` and `window_part_count`.
- Splitting prefers `WorkloadSnapshot` boundaries: a snapshot stays intact if it fits in the current part or in a fresh part.
- A single snapshot larger than a whole part is split across records, flows first and then signals. Every chunk repeats the workload metadata, while only the first chunk carries `resources`.
- Varying header fields are measured at their maximum encoded width when sizing parts, so a serialized part never exceeds the cap.
- Every window yields at least one message, even when no workloads were active.

Because flow counters are deltas, a receiver can fold parts independently; `nucleusd` ingests each part as a batch.

## ReceptorSelfHealth

| # | Field | Type |
| --- | --- | --- |
| 1 | `ringbuf_events_dropped` | uint64 |
| 2 | `grpc_batches_dropped` | uint64 |
| 3 | `active_flow_entries` | uint32 |
| 4 | `tracked_cgroups` | uint32 |
| 5 | `skb_events_filtered` | uint64 |
| 6 | `sock_ctx_misses` | uint64 |
| 7 | `precursor_events_ratelimited` | uint64 |
| 8 | `flow_map_capacity` | uint32 |
| 9 | `active_features` | repeated `Feature` |

See [Telemetry](../telemetry.md#self-health) for which counters are cumulative and which apply to one window.

## WorkloadSnapshot

| # | Field | Type | Meaning |
| --- | --- | --- | --- |
| 1 | `cgroup_id` | uint64 | `0` = node scope. |
| 2 | `cgroup_path` | string | Path relative to `receptord`'s cgroup root, with a leading `/`. |
| 3 | `namespace` | string | From the pod informer. |
| 4 | `pod_uid` | string | From the cgroup path. |
| 5 | `pod_name` | string | From the pod informer. |
| 6 | `container_name` | string | From the pod informer. |
| 7 | `systemd_unit` | string | From the cgroup path. |
| 11 | `container_id` | string | From the cgroup path. |
| 8 | `resources` | `CgroupResourceDelta` | Absent on a cgroup's first window, for unresolved cgroups and cgroup 0, and in later chunks of a split snapshot. |
| 9 | `flows` | repeated `FlowWindowRecord` | Flow deltas observed in the window. |
| 10 | `signals` | repeated `PrecursorRecord` | Precursor events observed in the window. |

## CgroupResourceDelta

| # | Field | # | Field |
| --- | --- | --- | --- |
| 1 | `sample_mono_ns` | 9 | `psi_cpu_some_delta_usec` |
| 2 | `cpu_usage_delta_usec` | 15 | `psi_cpu_full_delta_usec` |
| 3 | `cpu_throttled_delta_usec` | 10 | `psi_mem_some_delta_usec` |
| 4 | `cpu_nr_throttled_delta` | 11 | `psi_mem_full_delta_usec` |
| 5 | `memory_current_bytes` | 12 | `psi_io_some_delta_usec` |
| 6 | `memory_peak_bytes` | 16 | `psi_io_full_delta_usec` |
| 7 | `memory_high_events_delta` | 13 | `memory_max_events_delta` |
| 8 | `memory_oom_events_delta` | 14 | `memory_oom_kill_events_delta` |

Every field in `CgroupResourceDelta` is a `uint64`. See [Telemetry](../telemetry.md#resource-deltas) for field definitions.

## FlowWindowRecord

| # | Field | Type | Meaning |
| --- | --- | --- | --- |
| 1 | `direction` | `Direction` | `DIRECTION_INGRESS` or `DIRECTION_EGRESS`. |
| 2 | `protocol` | `Protocol` | `PROTOCOL_TCP` or `PROTOCOL_UDP`. |
| 3 | `family` | `Family` | `FAMILY_IPV4` or `FAMILY_IPV6` after IPv4-mapped normalization. |
| 4 | `remote_ip` | bytes | 4 bytes for IPv4, 16 bytes for IPv6. |
| 5 | `remote_port` | uint32 | Peer port for `EGRESS`; `0` for `INGRESS`. |
| 6 | `local_port` | uint32 | Service port for `INGRESS`; `0` for `EGRESS`. |
| 7 | `tx_bytes` | uint64 | Bytes sent in the window. |
| 8 | `rx_bytes` | uint64 | Bytes received in the window. |
| 9 | `tx_packets` | uint64 | TCP segments or UDP datagrams sent. |
| 10 | `rx_packets` | uint64 | TCP segments or UDP datagrams received. |
| 11 | `connect_successes` | uint32 | TCP `SYN_SENT -> ESTABLISHED` transitions. |
| 12 | `connect_failures` | uint32 | TCP `SYN_SENT -> CLOSE` transitions plus synchronous `connect()` errors. |
| 18 | `connect_attempts` | uint32 | TCP `CLOSE -> SYN_SENT` transitions plus synchronous `connect()` errors. |
| 19 | `active_closes` | uint32 | TCP `ESTABLISHED -> FIN_WAIT1` transitions. |
| 13 | `srtt_sum_us` | uint64 | Sum of `srtt_us >> 3` samples in microseconds. |
| 14 | `srtt_min_us` | uint32 | Minimum RTT sample (valid only when `srtt_samples > 0`). |
| 15 | `srtt_max_us` | uint32 | Maximum RTT sample (valid only when `srtt_samples > 0`). |
| 16 | `srtt_samples` | uint32 | Number of RTT samples collected. |
| 17 | `retransmits` | uint32 | TCP segments retransmitted in the window (`tcp_retransmit_skb`). |

Every counter is a per-window delta; see [Telemetry](../telemetry.md#flow-records) for counter semantics.

## PrecursorRecord

| # | Field | Type | Meaning |
| --- | --- | --- | --- |
| 1 | `mono_ns` | uint64 | `bpf_ktime_get_ns()` at the event. |
| 2 | `kind` | `SignalKind` | Precursor event classification. |
| 3 | `direction` | `Direction` | Socket direction, or `DIRECTION_UNSPECIFIED` when unavailable. |
| 4 | `protocol` | `Protocol` | Transport protocol, or `PROTOCOL_UNSPECIFIED` when unavailable. |
| 5 | `family` | `Family` | Address family, or `FAMILY_UNSPECIFIED` when unavailable. |
| 6 | `remote_ip` | bytes | 4 or 16 bytes; empty when the event has no peer address. |
| 7 | `remote_port` | uint32 | Actual peer port. |
| 8 | `local_port` | uint32 | Actual local port, as far as the kernel still retains it. |
| 9 | `reason_code` | uint32 | Positive errno for `SIGNAL_CONNECT_FAILURE` (`0` if app-aborted), `1` (accept queue) or `2` (SYN queue) for `SIGNAL_LISTEN_OVERFLOW`, kernel `enum skb_drop_reason` code for `SIGNAL_SKB_DROP`, or `0` for zero-window events. |

## NucleusDirective

| # | Field | Type | Handling in `receptord` |
| --- | --- | --- | --- |
| 1 | `ack_sequence_no` | uint64 | Ignored. |
| 2 | `flush_interval_ms` | uint32 | A non-zero value marks a settings directive: `receptord` updates the harvest interval (clamped to `100..10000 ms`) from the next window and replaces all four filter lists (fields 3 to 6; empty lists clear them). A value of `0` changes no setting, so per-batch acks never clear active filters. |
| 3 | `exclude_namespaces` | repeated string | Workloads whose resolved namespace is listed are dropped before resource sampling and serialization. Exclusion always wins over inclusion. |
| 4 | `include_namespaces` | repeated string | When non-empty, only workloads whose resolved namespace is listed are kept (workloads with no namespace, including node-scope `cgroup_id == 0`, are dropped). |
| 5 | `include_cgroup_prefixes` | repeated string | When non-empty, only workloads whose `cgroup_path` starts with a listed prefix are kept (unresolved cgroups and `cgroup_id == 0` are dropped). |
| 6 | `exclude_cgroup_prefixes` | repeated string | Workloads whose `cgroup_path` starts with a listed prefix are dropped before resource sampling and serialization. Exclusion always wins over inclusion. |
| | `reserved 10 to 29` | | Reserved for Milestone 2 autonomic reflex and gating directives. `contract_test.go` asserts this range. |

`receptord` enforces all four filter fields (`internal/agent/agent.go` and `internal/batch/builder.go`). `nucleusd` currently sends only fields 1 (`ack_sequence_no`) and 2 (`flush_interval_ms`) and has no configuration option to emit workload filters yet.
