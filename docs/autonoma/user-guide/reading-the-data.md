# Reading the data

`nucleusd` stores and exposes, for each node and cgroup, every remote endpoint a workload communicates with, its connection outcomes, TCP retransmits, precursor signals, and the cgroup's CPU, memory, and pressure metrics from its latest active window. See [HTTP API](../reference/api.md) for the complete JSON schema and [Telemetry](../telemetry.md) for how each counter is computed.

## Reach the API

Forward the `nucleusd` Service port in one terminal:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system port-forward svc/nucleusd 8080
```

Run the examples below in a second terminal against `localhost:8080`.

## List active workloads

Query `/v1/workloads` to see every cgroup with recent network activity:

```
curl -s localhost:8080/v1/workloads |
  jq -r '.[] | "\(.node)\t\(.namespace)/\(.pod)/\(.container)\t\(.cgroup_id)\t\(.cgroup_path)\t\(.systemd_unit)"'
```

Each entry represents one cgroup on one node. A multi-container pod has one entry per container cgroup that generated traffic, so filter by `container` when you want a single process group. Non-pod cgroups (systemd units or the node itself) leave pod fields empty and populate `cgroup_path` or `systemd_unit`; `cgroup_id` 0 represents node scope. An entry with only a `cgroup_id` means `receptord` could not find that ID under its cgroup tree; see [Bare cgroup_id workloads](../troubleshooting.md#bare-cgroup_id-workloads-in-k3d).

Narrow the response with exact-match query parameters:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e'
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client'
```

## A pod's outbound and inbound endpoints

Outbound dependencies appear as `EGRESS` endpoints. To list outbound traffic, retransmits, and average RTT for pod `e2e-client` in namespace `e2e`:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' |
  jq -r '.[] | .container as $c | .endpoints[] | select(.direction == "EGRESS")
         | "\($c)\t\(.protocol) \(.remote_ip):\(.remote_port)\ttx=\(.tx_bytes) rx=\(.rx_bytes) retx=\(.retransmits) srtt_avg_us=\(.srtt_avg_us)"'
```

Keep these details in mind when reading endpoint records:

- An `EGRESS` endpoint always sets `local_port` to 0 so all ephemeral client ports targeting the same peer collapse into a single record.
- `remote_ip` and `remote_port` record the address the socket connected or sent to. When kube-proxy translates a Kubernetes Service in netfilter (as in k3s), `remote_ip` is the Service ClusterIP rather than the backend pod IP.
- A DNS query shows up as `EGRESS UDP <nameserver>:53`, with the reply bytes counted in that same record's `rx_bytes` and no separate `INGRESS` record.
- Byte, packet, connect, and retransmit totals accumulate from when `nucleusd` first saw the endpoint, not from when the TCP connection opened.

Inbound service traffic appears as `INGRESS` endpoints, keyed by peer address and local service port with `remote_port` set to 0:

```
curl -s 'localhost:8080/v1/workloads?namespace=<ns>&pod=<pod>' |
  jq -r '.[] | .container as $c | .endpoints[] | select(.direction == "INGRESS")
         | "\($c)\t:\(.local_port) from \(.remote_ip)\trx=\(.rx_bytes) tx=\(.tx_bytes) retx=\(.retransmits)"'
```

## Failed connects and precursor signals

Connection failures show up in two places: on each endpoint (`connect_attempts`, `connect_successes`, and `connect_failures`) and in the workload's `signals` ring under kind `CONNECT_FAILURE` (carrying the Linux errno in `reason_code` and the event timestamp in `time`).

List every endpoint that has recorded at least one failed connect:

```
curl -s 'localhost:8080/v1/workloads' |
  jq -r '.[] | "\(.namespace)/\(.pod)/\(.container)" as $w | .endpoints[]
         | select(.connect_failures > 0)
         | "\($w)\t\(.remote_ip):\(.remote_port)\tattempts=\(.connect_attempts) ok=\(.connect_successes) failed=\(.connect_failures)"'
```

List the latest `CONNECT_FAILURE` events with timestamps and Linux errno codes:

```
curl -s 'localhost:8080/v1/workloads' |
  jq -r '.[] | "\(.namespace)/\(.pod)/\(.container)" as $w | .signals[]
         | select(.kind == "CONNECT_FAILURE")
         | "\(.time)\t\($w)\t\(.remote_ip):\(.remote_port)\terrno=\(.reason_code)"'
```

Common `CONNECT_FAILURE` errno codes are `111` (`ECONNREFUSED`, reset to SYN), `110` (`ETIMEDOUT`, SYN retries exhausted), `113` (`EHOSTUNREACH`), `101` (`ENETUNREACH`), and `0` (application closed the socket before the handshake finished). On kernels that support `fexit` trampolines, `tcp_v4_connect` and `tcp_v6_connect` also capture synchronous `connect()` failures that fail before the socket enters `SYN_SENT`; on arm64 kernels older than 6.4 where those optional sensors are skipped, only handshake failures after `SYN_SENT` are recorded.

Beyond `CONNECT_FAILURE`, `signals` retains up to the latest 32 precursor events per workload across all five signal kinds:

| Signal kind | What triggered it | `reason_code` meaning |
| --- | --- | --- |
| `CONNECT_FAILURE` | A TCP connect attempt failed during the handshake or synchronously in `connect()`. | Positive Linux errno (or `0` on application close before handshake completion). |
| `ZERO_WINDOW_LOCAL` | The workload's local TCP receive window dropped to zero. | `0` |
| `ZERO_WINDOW_REMOTE` | A remote peer advertised a zero TCP receive window. | `0` |
| `SKB_DROP` | The kernel dropped a packet for an actionable drop reason (requires Linux 5.17+ with `SKB_DROP_REASON` active). | Kernel `enum skb_drop_reason` code. |
| `LISTEN_OVERFLOW` | A listening socket dropped an incoming SYN or completed handshake (requires `fentry`/`fexit` trampolines). | `1` for accept-queue overflow, `2` for SYN-queue capacity. |

To inspect every recent precursor signal across all workloads:

```
curl -s 'localhost:8080/v1/workloads' |
  jq -r '.[] | "\(.namespace)/\(.pod)/\(.container)" as $w | .signals[]
         | "\(.time)\t\($w)\t\(.kind)\t\(.protocol) \(.direction)\t\(.remote_ip):\(.remote_port)\tlocal=:\(.local_port)\treason=\(.reason_code)"'
```

## Resource deltas

Fetch the latest cgroup CPU, memory, and pressure snapshot for a pod:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' |
  jq '.[] | select(.resources != null) | {container, last_seen, resources}'
```

When interpreting `resources`:

- Every delta field covers the final harvest window of the latest batch that included this cgroup. Quiet cgroups are not refreshed while they have no network traffic, so always read `resources` alongside `last_seen`.
- Dividing `cpu_usage_delta_usec` by the window length gives core utilization. At the default 500 ms window, 50,000 µs corresponds to 10% of one CPU core.
- `memory_current_bytes` and `memory_peak_bytes` are instantaneous readings taken at the end of that window.
- `resources` is `null` on a cgroup's first observed window (before a prior baseline exists) and for any cgroup `receptord` could not resolve in its cgroup tree.

See [Telemetry](../telemetry.md#resource-deltas) for exact file sources and when a field reports `0` on older kernels.

## Node health

Query `/v1/nodes` to inspect each `receptord` instance's version, kernel, active features, and drop counters:

```
curl -s localhost:8080/v1/nodes |
  jq '.[] | {node, receptord_version, kernel_release, last_seen, batches,
             features: .self_health.active_features,
             ringbuf_events_dropped: .self_health.ringbuf_events_dropped,
             grpc_batches_dropped: .self_health.grpc_batches_dropped,
             flow_map_capacity: .self_health.flow_map_capacity}'
```

To scrape the same node health gauges in Prometheus exposition format, query `/metrics`:

```
curl -s localhost:8080/metrics | grep '^nucleusd_'
```

See [Operating](operating.md#self-health) for healthy baseline values and what each counter indicates.

## What is not in the API

- `/v1/workloads` aggregates cumulative endpoint totals and keeps only the latest resource delta, rather than storing per-window flow breakdowns. Per-window flow records exist on the gRPC wire, and you can inspect the latest window locally with `receptorctl flows`.
- The JSON endpoint view omits `srtt_min_us`, `srtt_max_us`, `srtt_samples` (exposing only the aggregated `srtt_avg_us`), and `family` (implied by the formatted `remote_ip` string), even though `receptord` sends them on the wire.
- `nucleusd` keeps all data in memory with fixed retention bounds: a 10-minute idle TTL per workload, up to 10,000 workloads across all nodes, 4,096 endpoints per workload, and 32 signals per workload. Restarting `nucleusd` clears the store.
