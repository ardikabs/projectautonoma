# HTTP and diagnostic APIs

`nucleusd` serves its read-only HTTP API on `--http-listen` (default `:8080`) using `nucleus.NewHTTPHandler` (`internal/nucleus/http.go`). Its JSON shapes come from the view types in `internal/nucleus/view.go`. The `nucleusd` HTTP API is read-only, plaintext, and unauthenticated; see [Security posture](../user-guide/security.md).

`receptord` also serves two local interfaces: plain-HTTP liveness and readiness probes on `--health-listen` (default `:9090`), and an optional read-only diagnostic HTTP API over a Unix domain socket configured with `--diag-socket` and queried by `receptorctl`.

## nucleusd HTTP API

| Method and path | Response |
| --- | --- |
| `GET /v1/workloads?namespace=&pod=` | JSON array of [WorkloadView](#workloadview) |
| `GET /v1/nodes` | JSON array of [NodeView](#nodeview) |
| `GET /metrics` | Prometheus text exposition; see [Metrics](metrics.md) |
| `GET /healthz` | `ok` (plain text) |

General behaviour of `nucleusd`'s HTTP server:

- Only `GET` is routed (Go 1.22+ `ServeMux` method patterns). Another method on a known path receives `405 Method Not Allowed`, and an unknown path receives `404`.
- JSON responses set `Content-Type: application/json` and end with a newline. A marshalling failure returns `500` with the error text.
- Timestamps use RFC 3339 with nanoseconds in UTC (Go's `time.Time` JSON encoding).
- Arrays are never `null` in a well-formed response: an empty result is `[]`, and `endpoints` and `signals` are `[]` when empty. `resources` and `self_health` can be `null`.
- All data lives in memory and is lost when `nucleusd` restarts.

## GET /v1/workloads

Both query parameters are optional exact matches. An empty or absent value matches everything, and unrecognized parameters are ignored.

| Parameter | Matches |
| --- | --- |
| `namespace` | `namespace` of the workload |
| `pod` | `pod` (the pod name) of the workload |

`nucleusd` drops any workload unseen for more than 10 minutes before building the response. The response is sorted by `namespace`, `pod`, `container`, `cgroup_id`, then `node`.

### WorkloadView

Each entry represents one cgroup on one node, identified by `(node, cgroup_id)` because cgroup IDs are unique only within a node.

| Field | Type | Meaning |
| --- | --- | --- |
| `node` | string | `node_name` of the batches (`receptord`'s `--node-name`). |
| `cgroup_id` | uint64 | Socket-owner cgroup v2 ID. `0` is the node scope for events with no readable owning cgroup. |
| `cgroup_path` | string | Path relative to `receptord`'s cgroup root, with a leading `/`. Empty when the cgroup could not be resolved. |
| `namespace` | string | Kubernetes namespace, from the pod informer. |
| `pod_uid` | string | Pod UID parsed from the cgroup path (dashed form). |
| `pod` | string | Pod name, from the pod informer. |
| `container` | string | Container name, from the pod's container statuses. |
| `container_id` | string | Container ID parsed from the cgroup path, without a runtime prefix. |
| `systemd_unit` | string | The last path element when it ends in `.service`, for non-pod cgroups. |
| `last_seen` | time | When `nucleusd` last ingested a batch carrying this workload (`nucleusd`'s clock). |
| `resources` | [ResourcesView](#resourcesview) or `null` | The latest resource delta a batch carried for this workload, or `null` until one arrives. |
| `endpoints` | array of [EndpointView](#endpointview) | Every remote endpoint, at most 4096; the least recently seen entry is evicted beyond that cap. |
| `signals` | array of [SignalView](#signalview) | The latest 32 precursor events, oldest first. |

Metadata fields are only filled in and never cleared: a batch that lacks a value (for example an unresolved pod or a later part of a split window) keeps the existing metadata.

### ResourcesView

`ResourcesView` copies the latest `CgroupResourceDelta`. Every field except the two `memory_*_bytes` fields is a delta over one harvest window; the two memory fields are instantaneous readings at the end of that window. See [Telemetry](../telemetry.md#resource-deltas) for field definitions.

| Field | Type | Unit | Source |
| --- | --- | --- | --- |
| `cpu_usage_delta_usec` | uint64 | µs | `cpu.stat` `usage_usec` |
| `cpu_throttled_delta_usec` | uint64 | µs | `cpu.stat` `throttled_usec` |
| `cpu_nr_throttled_delta` | uint64 | count | `cpu.stat` `nr_throttled` |
| `memory_current_bytes` | uint64 | bytes, instantaneous | `memory.current` |
| `memory_peak_bytes` | uint64 | bytes, instantaneous | `memory.peak`; 0 without it |
| `memory_high_events_delta` | uint64 | count | `memory.events` `high` |
| `memory_oom_events_delta` | uint64 | count | `memory.events` `oom` |
| `memory_max_events_delta` | uint64 | count | `memory.events` `max` |
| `memory_oom_kill_events_delta` | uint64 | count | `memory.events` `oom_kill` |
| `psi_cpu_some_delta_usec` | uint64 | µs | `cpu.pressure` some `total` |
| `psi_cpu_full_delta_usec` | uint64 | µs | `cpu.pressure` full `total` |
| `psi_mem_some_delta_usec` | uint64 | µs | `memory.pressure` some `total` |
| `psi_mem_full_delta_usec` | uint64 | µs | `memory.pressure` full `total` |
| `psi_io_some_delta_usec` | uint64 | µs | `io.pressure` some `total` |
| `psi_io_full_delta_usec` | uint64 | µs | `io.pressure` full `total` |

The wire field `sample_mono_ns` is not exposed in `ResourcesView`.

### EndpointView

`EndpointView` holds the cumulative totals of one remote endpoint of a workload since `nucleusd` first saw it, summing every per-window delta it ingested. Each endpoint is keyed by `(direction, protocol, remote_ip, remote_port, local_port)`.

| Field | Type | Meaning |
| --- | --- | --- |
| `direction` | string | `EGRESS`, `INGRESS`, or `UNSPECIFIED`. |
| `protocol` | string | `TCP`, `UDP`, or `UNSPECIFIED`. |
| `remote_ip` | string | Dotted quad for IPv4 (including IPv4-mapped IPv6), RFC 5952 text for IPv6, empty if none. |
| `remote_port` | uint32 | Peer port for `EGRESS`; `0` for `INGRESS` (client ephemeral ports are aggregated). |
| `local_port` | uint32 | Local service port for `INGRESS`; `0` for `EGRESS` (local ephemeral ports are aggregated). |
| `tx_bytes`, `rx_bytes` | uint64 | Bytes sent and received. |
| `tx_packets`, `rx_packets` | uint64 | TCP segments or UDP datagrams. |
| `connect_attempts` | uint64 | TCP `CLOSE -> SYN_SENT` transitions plus synchronous `connect()` errors. |
| `connect_successes` | uint64 | TCP `SYN_SENT -> ESTABLISHED` transitions. |
| `connect_failures` | uint64 | TCP `SYN_SENT -> CLOSE` transitions plus synchronous `connect()` errors. |
| `active_closes` | uint64 | TCP `ESTABLISHED -> FIN_WAIT1` transitions. |
| `retransmits` | uint64 | Retransmitted TCP segments (`tcp_retransmit_skb`). |
| `srtt_avg_us` | uint64 | Total `srtt_sum_us` / total `srtt_samples` (integer division); `0` without samples. |
| `first_seen` | time | When `nucleusd` ingested the first window carrying the endpoint. |
| `last_seen` | time | When `nucleusd` ingested the latest window carrying the endpoint. |

See [Telemetry](../telemetry.md) for exact counter definitions. The wire fields `family`, `srtt_min_us`, `srtt_max_us`, and `srtt_samples` are not exposed on `EndpointView`.

### SignalView

`SignalView` represents one discrete precursor event emitted from the kernel ring buffer.

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | One of `CONNECT_FAILURE`, `ZERO_WINDOW_LOCAL`, `ZERO_WINDOW_REMOTE`, `SKB_DROP`, `LISTEN_OVERFLOW`, or `UNSPECIFIED`. All five concrete signal kinds are produced by `receptord`. |
| `remote_ip` | string | Formatted as for endpoints; empty if the event carried no peer address. |
| `remote_port` | uint32 | The actual peer port (not zeroed for `INGRESS`). |
| `reason_code` | uint32 | Depends on `kind`: for `CONNECT_FAILURE`, positive errno (`sk_err` or synchronous `-ret`, such as `111` for `ECONNREFUSED` or `101` for `ENETUNREACH`, or `0` when the application closed before handshake completion); for `LISTEN_OVERFLOW`, `1` (accept queue overflow) or `2` (SYN queue capacity); for `SKB_DROP`, the kernel's `enum skb_drop_reason` code; `0` for zero-window events. |
| `time` | time | Event timestamp on `receptord`'s clock: the batch's `boot_time_unix_ns` plus the event's `mono_ns`. |
| `direction` | string | `EGRESS` for connect failures, `INGRESS` for listen overflows, the socket's resolved direction for zero-window events, or best-effort socket direction (`UNSPECIFIED` when no socket is attached) for `SKB_DROP`. |
| `protocol` | string | `TCP` for connect failures, zero-window events, and listen overflows; `TCP`, `UDP`, or `UNSPECIFIED` for `SKB_DROP`. |
| `local_port` | uint32 | The actual local port as far as the kernel still retains it; `0` for an unbound client on `CONNECT_FAILURE` (see [Telemetry](../telemetry.md#known-limits)) or when unavailable on `SKB_DROP`. |

### Example

The following illustrative response shows one endpoint and one signal for a workload:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client'
```

```json
[
  {
    "node": "k3d-autonoma-e2e-server-0",
    "cgroup_id": 12345,
    "cgroup_path": "/kubepods/besteffort/pod0b6c.../3f2a...",
    "namespace": "e2e",
    "pod_uid": "0b6c...",
    "pod": "e2e-client",
    "container": "nc",
    "container_id": "3f2a...",
    "systemd_unit": "",
    "last_seen": "2026-12-25T10:00:05.123456789Z",
    "resources": {
      "cpu_usage_delta_usec": 812,
      "cpu_throttled_delta_usec": 0,
      "cpu_nr_throttled_delta": 0,
      "memory_current_bytes": 1576960,
      "memory_peak_bytes": 2097152,
      "memory_high_events_delta": 0,
      "memory_oom_events_delta": 0,
      "memory_max_events_delta": 0,
      "memory_oom_kill_events_delta": 0,
      "psi_cpu_some_delta_usec": 3,
      "psi_cpu_full_delta_usec": 0,
      "psi_mem_some_delta_usec": 0,
      "psi_mem_full_delta_usec": 0,
      "psi_io_some_delta_usec": 0,
      "psi_io_full_delta_usec": 0
    },
    "endpoints": [
      {
        "direction": "EGRESS",
        "protocol": "TCP",
        "remote_ip": "10.43.12.34",
        "remote_port": 5432,
        "local_port": 0,
        "tx_bytes": 0,
        "rx_bytes": 0,
        "tx_packets": 4,
        "rx_packets": 4,
        "connect_attempts": 4,
        "connect_successes": 0,
        "connect_failures": 4,
        "active_closes": 0,
        "retransmits": 0,
        "srtt_avg_us": 0,
        "first_seen": "2026-12-25T09:59:45.501234567Z",
        "last_seen": "2026-12-25T10:00:05.123456789Z"
      }
    ],
    "signals": [
      {
        "kind": "CONNECT_FAILURE",
        "remote_ip": "10.43.12.34",
        "remote_port": 5432,
        "reason_code": 111,
        "time": "2026-12-25T10:00:04.987654321Z",
        "direction": "EGRESS",
        "protocol": "TCP",
        "local_port": 0
      }
    ]
  }
]
```

## GET /v1/nodes

`GET /v1/nodes` returns one entry per `node_name` that has sent a batch, sorted by `node`. Nodes are never evicted while `nucleusd` is running.

### NodeView

| Field | Type | Meaning |
| --- | --- | --- |
| `node` | string | `node_name`. |
| `receptord_version` | string | The version stamped at build time (`-X main.version`), `dev` by default. |
| `kernel_release` | string | `uname -r` of the node. |
| `last_seen` | time | When `nucleusd` last ingested a batch from this node. |
| `batches` | uint64 | Messages ingested from this node name since `nucleusd` started, across reconnects and `receptord` restarts; each part of a split window counts. |
| `self_health` | [SelfHealthView](#selfhealthview) or `null` | The latest self-health report received. |

### SelfHealthView

`SelfHealthView` holds the latest `ReceptorSelfHealth` reported by the node (not summed across batches). See [Telemetry](../telemetry.md#self-health) for which fields are cumulative and which apply to the latest window.

| Field | Type |
| --- | --- |
| `ringbuf_events_dropped` | uint64 |
| `grpc_batches_dropped` | uint64 |
| `active_flow_entries` | uint32 |
| `tracked_cgroups` | uint32 |
| `skb_events_filtered` | uint64 |
| `sock_ctx_misses` | uint64 |
| `precursor_events_ratelimited` | uint64 |
| `flow_map_capacity` | uint32 |
| `active_features` | array of string: `SKB_DROP_REASON`, `MEMORY_PEAK`, `PSI`, `PSI_CPU_FULL`, `UNSPECIFIED` |

### Example

The following illustrative response shows one node entry:

```json
[
  {
    "node": "k3d-autonoma-e2e-server-0",
    "receptord_version": "dev",
    "kernel_release": "6.8.0-39-generic",
    "last_seen": "2026-12-25T10:00:05.123456789Z",
    "batches": 1234,
    "self_health": {
      "ringbuf_events_dropped": 0,
      "grpc_batches_dropped": 0,
      "active_flow_entries": 17,
      "tracked_cgroups": 9,
      "skb_events_filtered": 0,
      "sock_ctx_misses": 0,
      "precursor_events_ratelimited": 0,
      "flow_map_capacity": 32768,
      "active_features": ["SKB_DROP_REASON", "MEMORY_PEAK", "PSI", "PSI_CPU_FULL"]
    }
  }
]
```

## Store limits

The in-memory store enforces four fixed limits defined in `internal/nucleus/store.go`.

| Limit | Value | Effect |
| --- | --- | --- |
| Workload TTL | 10 min | A workload unseen for longer is dropped on reads and by an ingest sweep running at most once per minute. |
| Workloads | 10,000 across all nodes | A new workload beyond the cap evicts the least recently seen workload (`nucleusd_workloads_evicted_total`). |
| Endpoints per workload | 4,096 | A new endpoint beyond the cap evicts the least recently seen endpoint (`nucleusd_endpoints_evicted_total`). |
| Signals per workload | 32 | The oldest signal is dropped. |

## receptord health endpoints

When `--health-listen` is non-empty (default `:9090`), `receptord` serves plain-HTTP liveness and readiness probes (`internal/agent/health.go`). The server starts before the pod cache syncs and before BPF programs load, and stays up until `agent.Run` returns. Both routes accept `GET` only (`405` otherwise), set `Cache-Control: no-store`, and return plain-text status strings.

| Method and path | `200 OK` condition | `503 Service Unavailable` body |
| --- | --- | --- |
| `GET /healthz` | Before the harvest loop starts: within the 60 s startup grace window. Once the loop starts: a harvest tick completed within `max(3 × flush_interval, 5s)`. | `startup did not finish` or `harvest loop stalled` |
| `GET /readyz` | BPF sensors are loaded, at least one batch has been built, and shutdown has not started. | `starting` or `stopping` |

## receptord local diagnostic socket API

When `--diag-socket` is set (empty disables it; `receptorctl` defaults to `/run/autonoma/receptord.sock`), `receptord` serves a read-only JSON HTTP API over a Unix domain socket (`internal/diag/server.go`, `internal/diag/types.go`). `receptord` creates the parent directory with mode `0700`, binds the socket with mode `0600`, removes it cleanly on shutdown, and accepts `GET` requests only (`405` otherwise, with `Cache-Control: no-store`).

| Method and path | Response type | Contents |
| --- | --- | --- |
| `GET /v1/health` | `diag.HealthResponse` | Node identity (`receptord_version`, `node_name`, `kernel_release`), `drain_path`, `flush_interval_ms`, `harvest_windows`, `last_harvest_time`, window timestamps (`window_start_mono_ns`, `window_end_mono_ns`, `boot_time_unix_ns`), `tracked_cgroups`, `flow_map` (`active_entries`, `capacity`, `utilization`), and `lost_events` (`ringbuf_events_dropped`, `grpc_batches_dropped`, `skb_events_filtered`, `sock_ctx_misses`, `precursor_events_ratelimited`). |
| `GET /v1/features` | `diag.FeaturesResponse` | `active_features` (proto enum names such as `FEATURE_SKB_DROP_REASON`), `loaded_programs`, and `skipped_programs`. |
| `GET /v1/flows` | `diag.FlowsResponse` | Latest harvest window bounds (`boot_time_unix_ns`, `window_start_mono_ns`, `window_end_mono_ns`, `last_harvest_time`) and `workloads`, each carrying metadata, latest `resources`, per-window `flows`, and per-window `signals`. |
