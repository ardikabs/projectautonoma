# Operating

The commands below target the k3d cluster `k3d-autonoma-e2e`. For any other disposable cluster, substitute `--context <your-context>` and review [Security posture](security.md) first.

## Logs

Both daemons write structured `key=value` logs to stderr using Go's `log/slog` text handler:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system logs ds/receptord
kubectl --context k3d-autonoma-e2e -n autonoma-system logs deploy/nucleusd
```

### `receptord` messages

| Level | Message | When it appears |
| --- | --- | --- |
| WARN | `streaming to nucleusd in plaintext without authentication (--insecure)` | At startup when running with `--insecure` (such as through `deploy/k8s/overlays/insecure/`). |
| INFO | `health endpoints listening` | At startup once the probe HTTP server binds `--health-listen` (`addr`). |
| INFO | `no in-cluster Kubernetes config` | With `--kube=auto` outside a pod; `reason` explains why, and `receptord` continues without pod metadata. |
| INFO | `no Kubernetes client: running without pod metadata` | When running with `--kube=none` or without an in-cluster config. |
| WARN | `flow map memory budget is below the minimum capacity: using the minimum, above the budget` | When the 1,024-entry floor overrides `--flow-map-mem-budget`. |
| WARN | `optional sensor skipped: the kernel cannot attach it` | One line per skipped optional `fentry`/`fexit` trampoline program (`program=<name>`), such as on arm64 kernels older than 6.4. |
| WARN | `cgroup inotify watcher unavailable, falling back to rescan` | When Linux `inotify` cannot watch the cgroup tree (`err`), so `receptord` rescans on cache misses instead. Similar warnings appear if `inotify` hits watch limits, fails to poll/read, or overflows its event queue. |
| INFO | `diagnostic socket listening` | At startup when `--diag-socket` is enabled (`path`). |
| INFO | `receptord started` | Once after the first harvest window. Carries `kernel`, `node`, `nucleus`, `transport` (`mtls` or `insecure`), `programs`, `skipped`, `drain_path` (`batch` or `iterate`), `features`, `cgroup_root`, `cgroup_watching`, `flush_interval`, `flow_map_capacity`, `flow_map_mem_budget`, and `possible_cpus`. |
| INFO | `tls key pair reloaded` | With mTLS, after `receptord` reloads a rotated client certificate and key (`cert`, `serial`, `not_after`). |
| WARN | `tls key pair reload failed, keeping the previous certificate` | With mTLS, when a changed certificate or key file cannot be loaded (`err`). |
| WARN | `telemetry stream down` | When the gRPC stream fails or cannot connect (`target`, `err`, `retry_in`). |
| INFO | `flush interval changed` | When a `nucleusd` directive changes the harvest cadence (`from`, `to`). |
| WARN | `harvest` | When a window harvest fails (`err`, `flows`; a partial drain still ships the flows it collected). |
| WARN | `read sensor counters` | When `RECEPTOR_TELEMETRY` cannot be read. |
| ERROR | `precursor event reader stopped` | When the kernel ring-buffer reader fails; no further precursor events arrive until restart. |
| ERROR | `health server stopped` / `diagnostic server stopped` | When the probe HTTP server or optional diagnostic Unix socket server stops unexpectedly (`err`). |
| INFO | `receptord stopping` | Clean shutdown after `SIGTERM` or `SIGINT`. |
| ERROR | `receptord failed` | Fatal startup or runtime error (`err`, exit status 1). See [Troubleshooting](../troubleshooting.md). |

CLI flag errors print `receptord: <error>` to stderr and exit with status 2.

### `nucleusd` messages

| Level | Message | When it appears |
| --- | --- | --- |
| INFO | `nucleusd starting` | At startup (`version`, `grpc`, `grpc_transport` (`mtls` or `insecure`), `http`, `flush_interval`). |
| WARN | `gRPC is served in plaintext without client authentication (--insecure)` | At startup when running with `--insecure` (such as via `deploy/k8s/overlays/insecure/`). |
| INFO | `HTTP API is served in plaintext: it is read-only and in-cluster` | At startup (`http`). |
| INFO | `tls handshake failed` | With mTLS, when a client fails the handshake (`peer`, `err`), including untrusted certificates or port scans. Rate-limited to 10 lines per second (burst 10); dropped lines trigger `tls handshake failures suppressed` (`count`). |
| INFO | `tls key pair reloaded` | With mTLS, after `nucleusd` reloads a rotated server certificate and key (`cert`, `serial`, `not_after`). |
| WARN | `tls key pair reload failed, keeping the previous certificate` | With mTLS, when a changed certificate or key file cannot be loaded (`err`). |
| ERROR | `gRPC credentials` | With mTLS, when the CA, certificate, or key cannot be read at startup (`err`, exit status 1). |
| INFO | `receptord stream opened` / `receptord stream closed` | Per agent stream (`peer` is the `receptord` pod's remote address). |
| INFO | `shutting down` | Clean shutdown on `SIGTERM` or `SIGINT`. |
| WARN | `HTTP shutdown` | When the HTTP server does not drain within 5 seconds. |
| ERROR | `listen for gRPC` / `listen for HTTP` / `nucleusd failed` | Fatal listener or server failure (`err`, exit status 1). |

## Health endpoints and probes

`receptord` serves plain-HTTP `/healthz` and `/readyz` on `--health-listen` (default `:9090`, wired to the DaemonSet probes in `deploy/k8s/base/receptord.yaml`). Both endpoints accept `GET` only, return short plain-text status strings with no telemetry data, and read atomic state so a stalled harvest loop cannot block a probe:

- `GET /readyz` returns `200 ok` once the eBPF sensors are loaded and `receptord` has built at least one batch. It returns `503 starting` before that and `503 stopping` as soon as shutdown starts.
- `GET /healthz` returns `200 ok` for a 60-second startup grace period (covering the 30-second pod-cache sync timeout, sensor loading, and slack), then returns `503 startup did not finish` if startup stalls. Once the harvest loop is running, `/healthz` returns `200 ok` while the loop completes a tick within `max(3 x flush interval, 5 s)`, and `503 harvest loop stalled` otherwise.

`nucleusd` serves `GET /healthz` (body `ok`) on port 8080 for both readiness and liveness probes.

## Self-health

Every telemetry batch carries a `ReceptorSelfHealth` message. `nucleusd` keeps the latest snapshot per node and exposes it on `/v1/nodes` and as gauges on `/metrics`:

```
curl -s localhost:8080/v1/nodes |
  jq '.[] | {node, receptord_version, kernel_release, last_seen, batches, self_health}'
```

Key fields to watch:

| Field | Healthy value | What an unhealthy value means |
| --- | --- | --- |
| `last_seen` | Within a few flush intervals of now | The node's `receptord` is not streaming; inspect its pod status, probes, and logs. |
| `ringbuf_events_dropped` | 0 | Precursor events were dropped either in the 512 KiB kernel ring buffer or in the 4,096-event userspace buffer. |
| `grpc_batches_dropped` | 0 | `nucleusd` was unreachable long enough for the 64-batch send queue to overwrite old batches. |
| `sock_ctx_misses` | 0 | `SOCK_CTX` could not be allocated for some sockets. UDP datagrams still count (keys are rebuilt per datagram), while a TCP socket without `SOCK_CTX` misses byte, segment, and RTT counts at `tcp_probe` (connect attempts and failures still count). |
| `precursor_events_ratelimited` | 0 (or low during bursts) | Per-CPU precursor token bucket throttled precursor signals (`--ratelimit-rate`, `--ratelimit-burst`). |
| `active_flow_entries` vs `flow_map_capacity` | Well below capacity | At capacity, the LRU flow maps evict active flows within a window. |
| `active_features` | Matches kernel capabilities | See [Telemetry](../telemetry.md#feature-flags) for `SKB_DROP_REASON`, `MEMORY_PEAK`, `PSI`, and `PSI_CPU_FULL`. |

See [Telemetry](../telemetry.md#self-health) for counter details and [Metrics](../reference/metrics.md) for Prometheus metric names.

## Local inspection with `receptorctl`

When you start `receptord` with `--diag-socket` (for example `--diag-socket=/run/autonoma/receptord.sock`; disabled by default in the DaemonSet), it opens a local read-only Unix domain socket (mode `0600`) that `receptorctl` can query directly on the node without going through `nucleusd`:

```
receptorctl --socket /run/autonoma/receptord.sock health
receptorctl --socket /run/autonoma/receptord.sock features
receptorctl --socket /run/autonoma/receptord.sock flows
```

Pass `--output json` for machine-readable output or `--timeout` (default `5s`) to adjust the request deadline. `health` reports node identity, harvest counts, flush interval, drain path, flow map utilization, and drop/miss counters; `features` lists active features alongside loaded and skipped eBPF programs; `flows` prints the workloads, flows, and precursor signals from the latest harvest window.

## Stop, kill, and restart

### Clean stop (`SIGTERM`, `SIGINT`)

On shutdown, `/readyz` flips to `503 stopping` immediately. `receptord` stops the harvest loop, shuts down the gRPC client, closes the ring-buffer event reader, detaches every `bpf_link`, and releases the programs and maps. Any in-progress window and batches still sitting in the send queue are discarded.

### Hard kill (`kill -9`, OOM kill, crash)

`receptord` pins nothing to `bpffs` and attaches every program through a file-descriptor-backed `bpf_link`. When the process exits or is killed, the kernel closes those file descriptors, detaches all programs, and frees every map (including `SOCK_CTX`). Because the kernel releases closed BPF programs asynchronously, old IDs can remain visible in `bpftool prog show` for roughly a second. The hard-kill check in `make e2e` verifies that old program and map IDs disappear within 10 seconds, though we have not run `make e2e` yet.

### What happens after `receptord` restarts

- The replacement process creates fresh maps; the interrupted window and queued batches from the dead process are lost.
- Pre-existing sockets have no `SOCK_CTX` in the new map. `receptord` adopts each socket on its next `tcp_probe`, `tcp_sendmsg`, or UDP datagram using the mid-life direction heuristic and takes fresh counter baselines so historical bytes are not double-counted. An adopted TCP client that bound an explicit local port is classified as `INGRESS`.
- `sequence_no` restarts from 1 and self-health counters restart from 0. `nucleusd` preserves the node's cumulative `batches` count across reconnects and continues aggregating endpoints under the same node and cgroup ID.

### What happens when `nucleusd` restarts

Because `nucleusd` stores everything in memory, a restart clears all workloads, endpoint totals, and signals. Each `receptord` detects the broken stream, retries after 500 ms with exponential backoff up to 30 seconds (resetting to 500 ms once a stream sends or receives a message), and buffers up to 64 batches while disconnected. When the stream reconnects, `nucleusd` sends its initial directive to re-apply the flush interval (and any namespace or cgroup-prefix filters configured in directives).

On `SIGTERM` or `SIGINT`, `nucleusd` waits up to 5 seconds for graceful gRPC shutdown before closing active agent streams. Because `receptord` streams stay open indefinitely, `nucleusd` usually waits the full 5 seconds before cutting them.

## Kernel support

`receptord` requires Linux with kernel BTF (`/sys/kernel/btf/vmlinux`), cgroup v2, all 28 `KernelLayout` fields present in BTF, and `tp_btf` program attach support. We have tested the kernel matrix on Linux 5.15 and 6.1 (x86_64) and 6.8 (arm64); see [Kernel compatibility](../reference/kernel-compatibility.md) for the full matrix and test results.

`receptord` ships 13 eBPF programs in two tiers:

| Tier | Programs | Loading behavior |
| --- | --- | --- |
| Required `tp_btf` (4) | `tcp_set_state` (`inet_sock_set_state`), `tcp_probe`, `tcp_retransmit` (`tcp_retransmit_skb`), and `skb_drop` (`kfree_skb`) | The first three always load. `skb_drop` loads only on kernels 5.17 and newer whose `kfree_skb` tracepoint includes a drop reason argument. |
| Optional `fentry`/`fexit` trampolines (9) | `udp_sendmsg`, `udp_v6_sendmsg`, `udp_recv`, `tcp_v4_connect`, `tcp_v6_connect`, `tcp_sendmsg`, `tcp_conn_req`, `tcp_v4_syn_recv`, and `tcp_v6_syn_recv` | Skipped gracefully when the kernel cannot attach BPF trampolines (such as arm64 kernels older than 6.4). |

### Degraded mode on arm64 kernels older than 6.4

arm64 kernels older than 6.4 lack ftrace direct calls (BPF trampolines) and cannot attach `fentry` or `fexit` programs. On those kernels:

- All 9 optional trampoline programs fail to attach as unsupported. `receptord` closes each one, logs `optional sensor skipped: the kernel cannot attach it`, and lists them under `skipped` in the `receptord started` log line (and in `receptorctl features`).
- The `tp_btf` sensors load and run normally, so core TCP connection tracking, byte/packet volume, RTT, retransmits, zero-window signals, and `skb_drop` (on kernels 5.17+) continue working.
- UDP flows (`udp_*`), synchronous `connect()` failures that return before entering `SYN_SENT` (`tcp_v4_connect`, `tcp_v6_connect`), send-path TCP counter advances (`tcp_sendmsg`), and listen-queue overflow signals (`tcp_conn_req`, `tcp_v4_syn_recv`, `tcp_v6_syn_recv`) are not reported. Nothing in the `nucleusd` API flags these skipped sensors; check the `receptord` startup log or `receptorctl features`.

Our privileged test suite exercises this fallback path by injecting an unsupported attach error (`TestAgentEndToEndLocal/WithoutFentry`). We have not run the full `receptord` binary on a real arm64 kernel older than 6.4; the kernel matrix ran only the gate and loader tests on arm64 6.1.

Any other attach error, or any failure on a required `tp_btf` program, rolls back all loaded programs and exits with `load sensors: attach program <name>: ...`.

## Upgrading

Roll out a new `receptord` image with:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system rollout restart ds/receptord
```

The DaemonSet replaces one pod at a time (`maxUnavailable: 1`). Because BPF maps are not pinned, upgrades are not hitless: each node has a brief observation gap between the old pod exiting and the replacement loading its sensors.
