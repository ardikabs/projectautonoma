# Architecture

## Data plane and control plane

Autonoma runs as two daemons.

`receptord` is the data plane. It runs once per node as a DaemonSet
(`deploy/k8s/base/receptord.yaml`). It loads the BPF sensors into the host
kernel, drains per-window aggregates on a timer, attributes flows and signals
to workloads, and streams batches to `nucleusd` over mTLS (or plaintext with
`--insecure`). Every sensor is strictly passive: `receptord` never drops,
delays, or rewrites packets or sockets, and it keeps no state beyond the
current window and a bounded send queue.

`nucleusd` is the control plane. It runs as a single replica
(`deploy/k8s/base/nucleusd.yaml`) that accepts gRPC telemetry streams from
every `receptord`, folds incoming deltas into an in-memory store, and serves
read-only JSON (`/v1/workloads`, `/v1/nodes`) and Prometheus metrics
(`/metrics`) over HTTP. It replies on each stream with batch acknowledgments
and directives; today `nucleusd` only directs the flush interval.

In the default Kubernetes deployment (`deploy/k8s/`), `StatefulSet/nucleusd`
runs with `--tls-auto` and a `1Gi` PVC mounted at `/var/lib/nucleusd` (for
SQLite WAL persistence plus `ca.crt`/`ca.key`), publishes only the public
`ca.crt` in `Secret/autonoma-ca`, rotates an in-memory server certificate, and
approves/signs `certificates.k8s.io/v1` CSRs for
`autonoma.dev/receptord-client`. `DaemonSet/receptord` runs with `--tls-csr`
and obtains/rotates per-node client certificates in memory. A separate
`deploy/k8s/overlays/insecure/` overlay switches both daemons to `--insecure`
for local plaintext testing.

## The pipeline

```
 kernel (per CPU, in the context of whichever task hit the hook)
 ------------------------------------------------------------------------
  tp_btf (4 required, skb_drop on >= 5.17):
    inet_sock_set_state, tcp_probe, tcp_retransmit_skb, kfree_skb
  fentry / fexit (9 optional trampolines):
    tcp_v4_connect, tcp_v6_connect, tcp_sendmsg,
    tcp_conn_request, tcp_v4_syn_recv_sock, tcp_v6_syn_recv_sock,
    udp_sendmsg, udpv6_sendmsg, skb_consume_udp
          |
          +--> FlowKey + counters (cgroup ID from sk->sk_cgrp_data)
          |      -> SOCK_CTX (per socket)
          |      -> FLOW_STATS_<FLOW_EPOCH[0]> (LRU per-CPU hash)
          +--> PRECURSOR_EVENTS ring buffer (rate-limited per CPU)
                 (CONNECT_FAILURE, ZERO_WIN_*, LISTEN_OVERFLOW, SKB_DROP)
 ------------------------------------------------------------------------
 receptord userspace (Go, internal/agent)            once per flush interval
   harvest.Harvester    flip FLOW_EPOCH, drain old map in 256-key chunks,
                        reduce per-CPU values
   harvest.EventReader  goroutine drains ring buffer into a 4096-event buffer
   batch.Builder        group by cgroup ID; cgroups.Resolver (inotify +
                        fallback rescan) resolves ID to path, pod UID, and
                        container ID; podmeta.Informer resolves UID to pod,
                        namespace, and container name; cgroups.ReadSample
                        computes resource deltas; apply directive filters;
                        split batches at 256 KiB
   diag.State           optional local read-only Unix socket for receptorctl
   transport.Queue      64 batches, oldest overwritten when full
   transport.Client     gRPC NucleusIngress.StreamTelemetry over mTLS,
                        reconnect with backoff 500 ms .. 30 s
 ------------------------------------------------------------------------
 wire: autonoma.v1 ReceptorTelemetryBatch  <->  NucleusDirective
 ------------------------------------------------------------------------
 nucleusd (internal/nucleus)
   Store.Ingest         per (node, cgroup ID) workload: metadata, latest
                        resources, cumulative endpoint totals, last 32 signals
   HTTP :8080           /v1/workloads  /v1/nodes  /metrics  /healthz
```

### Kernel hooks

The 13 production programs live under `bpf/receptord-ebpf/src/sensors/`. Four
use `tp_btf` (`tcp_set_state`, `tcp_probe`, `tcp_retransmit`, and `skb_drop`),
and nine use `fentry` or `fexit` trampolines (`tcp_v4_connect`,
`tcp_v6_connect`, `tcp_sendmsg`, `tcp_conn_req`, `tcp_v4_syn_recv`,
`tcp_v6_syn_recv`, `udp_sendmsg`, `udp_v6_sendmsg`, and `udp_recv`).

The TCP programs (`tcp.rs` and `listen.rs`) track socket state transitions,
counter deltas, RTT samples, retransmits, synchronous `connect()` errors,
edge-triggered zero-window states, and listen-queue overflows. The UDP programs
(`udp.rs`) count sent and delivered datagrams. On kernels 5.17 and newer where
`kfree_skb` carries a drop reason argument, `skb_drop` (`skb.rs`) filters
packet drops through `DROP_REASON_FILTER` and emits actionable drop events.

Every hook reads socket ownership from `sk->sk_cgrp_data.cgroup->kn->id`
instead of the interrupted task's cgroup, keeping attribution accurate inside
softirq. Kernel struct fields are read at byte offsets resolved from the
running kernel's BTF and injected before load; see
[BPF development](bpf-development.md#reading-kernel-fields-kread-and-injected-offsets).
Precursor events pass through a per-CPU token bucket (`PRECURSOR_RATELIMIT`)
before entering `PRECURSOR_EVENTS`.

### Harvest and batching

At the end of every flush interval, `harvest.Harvester` (`internal/harvest`)
flips `FLOW_EPOCH` and drains the map the kernel just stopped writing to. In
parallel, `harvest.EventReader` continuously moves records out of the
`PRECURSOR_EVENTS` ring buffer into a 4096-entry userspace buffer.

`batch.Builder` (`internal/batch`) groups flows and events by cgroup ID. Each
group becomes a `WorkloadSnapshot` carrying the metadata supplied by the cgroup
resolver and pod informer, plus a cgroup resource delta against the previous
window whenever the cgroup directory is present. The builder then applies any
namespace or cgroup-prefix filters received from `nucleusd` and splits any
window larger than 256 KiB into multiple batches. If the diagnostic socket
(`internal/diag`) is enabled, the loop updates its snapshot after building each
window so `receptorctl` can inspect local state without touching the kernel.

### Transport and control plane

`transport.Queue` (`internal/transport`) holds up to 64 batches and overwrites
the oldest entry when full, so an unreachable `nucleusd` bounds memory usage
and never stalls harvesting. `transport.Client` keeps one bidirectional gRPC
stream open and reconnects with exponential backoff from 500 ms up to 30 s.

In `nucleusd` (`internal/nucleus`), each received batch is folded into an
in-memory store under a mutex. Because flow counters are per-window deltas, the
store adds them into per-endpoint totals. HTTP handlers copy views out of the
store while holding its lock.

### Startup order in `agent.Run`

`agent.Run` (`internal/agent/agent.go`) brings subsystems up in a strict order
so probes work during initialization and the first telemetry window is clean:

1. Validate `--nucleus` and transport security (`mTLS` files via
   `internal/tlsconf` or explicit `--insecure`), then read the kernel release.
2. Start the plain-HTTP health server (`/healthz` and `/readyz`) first so
   kubelet sees a live process while pod syncing and BPF loading run.
3. Start the node-scoped pod informer and wait up to 30 s for its initial
   cache sync, keeping that wait out of the first telemetry window.
4. Load kernel BTF, resolve `KernelLayout`, and probe `kfree_skb` drop reasons
   via `kernlayout.ResolveDropReasons`.
5. Parse and validate the embedded BPF object, size the flow maps to fit the
   memory budget, load and attach programs (omitting `skb_drop` on kernels
   below 5.17 and skipping unsupported optional trampolines), and mark BPF as
   loaded for `/readyz`.
6. Create the harvester and ring-buffer reader, start the Linux `inotify`
   cgroup watcher (falling back to throttled rescans if `inotify` cannot
   start), create the batch builder, and bind the optional diagnostic Unix
   socket if configured.
7. Start the transport queue and gRPC stream client, then enter the harvest
   tick loop. The startup summary line `receptord started` is logged once the
   first window completes.

## The epoch-flip harvest

Flow maps store per-window values rather than cumulative totals. Minimum and
maximum RTT cannot be recovered from cumulative sums, and LRU eviction would
corrupt cumulative deltas. The agent therefore alternates between `FLOW_STATS_0`
and `FLOW_STATS_1`, selected by `FLOW_EPOCH[0]`, which only userspace writes.

1. A sensor reads `e = FLOW_EPOCH[0]` and updates its CPU's entry for the flow
   key in `FLOW_STATS_e`. On a miss, `get_or_insert` in `sensors/common.rs`
   inserts a zeroed entry with `BPF_NOEXIST` and looks it up again; hits never
   take the insert path.
2. `Harvester.Harvest` (`internal/harvest/harvest.go`) reads `CLOCK_MONOTONIC`
   as the window end, writes `FLOW_EPOCH[0] = 1 - e`, and drains `FLOW_STATS_e`
   using `BPF_MAP_LOOKUP_AND_DELETE_BATCH` in chunks of at most 256 keys.
3. `harvest.Reduce` folds each key's per-CPU values: counters and `srtt_sum_us`
   are summed, while `srtt_min_us` and `srtt_max_us` take the minimum and
   maximum across CPUs with `srtt_samples > 0`.
4. If a sensor read the old epoch just before the flip and writes into
   `FLOW_STATS_e` after the drain finishes, that update is not lost. The drain
   of the same map two windows later collects it under that later window.

Windows are contiguous: each starts where the previous one ended, and the first
starts when the harvester is created. If the kernel rejects batch lookup-delete
(expected below kernel 5.6, so not on any supported kernel), the harvester
falls back to iterate-then-delete, which can drop an update arriving between
lookup and delete. The startup log reports the active path as `drain_path`. If
flipping `FLOW_EPOCH` fails, no window closes and nothing is queued for that
tick.

## Direction rules

Each socket's direction is decided once and stored in its `SOCK_CTX` socket
storage so every counter on that socket maps to the same flow key.

| Socket | Rule | Direction |
| --- | --- | --- |
| TCP seen at `CLOSE -> SYN_SENT` | Active open (rule 1) | EGRESS |
| TCP seen at `SYN_RECV -> ESTABLISHED` | Accepted child (rule 1) | INGRESS |
| TCP first seen mid-life (for example, already open before `receptord` started) | Fallback test (rule 2) | INGRESS if `sk_userlocks & SOCK_BINDPORT_LOCK` (4), else EGRESS |
| UDP at its first datagram | Fallback test (rule 2) | Same `SOCK_BINDPORT_LOCK` test |

This produces three notable behaviors:

- A UDP reply received on an EGRESS socket (such as a DNS answer) is counted as
  `rx_bytes` and `rx_packets` on the EGRESS flow, never as an INGRESS flow.
- A TCP socket first seen mid-life initializes its `SOCK_CTX` snapshots from
  the current `tcp_sock` counters, so pre-existing byte and segment history is
  excluded.
- A TCP client that explicitly called `bind()` to a fixed port before
  `receptord` started is classified as INGRESS by rule 2.

To bound flow map cardinality, an EGRESS `FlowKey` zeroes `local_port`, while
an INGRESS `FlowKey` zeroes `remote_port` and keeps the local service port in
`local_port`. Precursor events keep both actual ports whenever the kernel still
has them. See [Telemetry](../telemetry.md) for every counter and event field.

## Ownership and attribution

Every hook reads the socket owner's cgroup v2 kernfs ID directly from the
socket; on 64-bit kernels this matches the cgroup directory's inode number. A
socket whose cgroup pointer cannot be read falls back to cgroup ID 0 (node
scope).

`cgroups.Resolver` (`internal/cgroups/resolve.go` and `watch_linux.go`) walks
the host cgroup v2 hierarchy (defaulting to `/host/sys/fs/cgroup` when present,
otherwise `/sys/fs/cgroup`) to index directories by inode, then maintains that
index with Linux `inotify` watches for directory creates, moves, and deletes.
If `inotify` is unavailable, hits watch limits, or overflows its event queue,
the resolver degrades to throttled rescans on lookup misses (at most once per
second). Unresolvable IDs are negatively cached for 30 s, capped at 4096
entries.

`cgroups.ParsePath` extracts the pod UID and container ID from the resolved
cgroup path, supporting both the systemd driver
(`kubepods-...-pod<uid>.slice/cri-containerd-<id>.scope`, plus `docker-` and
`crio-`) and the cgroupfs driver (`/kubepods/[<qos>/]pod<uid>/<id>`). When
multiple pod segments appear (for instance in k3d, where the node itself is a
container), the innermost segment wins. A leaf ending in `.service` is recorded
as a systemd unit name.

Namespace, pod name, and container name come from `podmeta.Informer`
(`internal/podmeta`), which watches only pods with `spec.nodeName` matching the
local node. Lookups key by pod UID and match the bare container ID against the
pod's container statuses.

## What the prototype leaves out

Several control-plane, security, and verification capabilities are intentionally
out of scope for the current prototype:

| Area | Current state |
| --- | --- |
| `nucleusd` persistence, HA, and analytics | `nucleusd` keeps data in a single-replica in-memory store. Storage persistence, high availability, endpoint classification, correlation, and anomaly detection are not implemented. |
| Setting workload filters from `nucleusd` | `receptord` enforces all four directive filter lists (`include`/`exclude` namespaces and cgroup prefixes), but `nucleusd` currently only sets `flush_interval_ms` and has no flag or API to push filter lists. |
| Authenticated HTTP API on `:8080` | The gRPC ingest stream on `:7443` uses mTLS by default, while the read-only HTTP API on `:8080` remains plaintext and unauthenticated for in-cluster use. |
| Automated CI pipeline | No `.github/workflows/ci.yml` exists in the repository yet; verification runs manually via `make`. |
| Full-scale benchmarks and soak tests | The 50k RPS benchmark and 15-minute control-plane disconnect resilience test have not been run. The k3d `make e2e` and `make bench` runbooks are in place for manual execution. |
