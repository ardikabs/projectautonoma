# Metrics

`nucleusd` serves Prometheus metrics at `GET /metrics` on `--http-listen`
(default `:8080`). They come from one collector (`internal/nucleus/metrics.go`)
that reads the store at scrape time. The registry is a fresh
`prometheus.NewRegistry()`, so there are no `go_*` or `process_*` metrics.
`receptord` serves no metrics (SRS §2.2).

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `nucleusd_batches_total` | counter | `node` | Telemetry batches ingested from the node since `nucleusd` started. Each part of a split window counts. Survives receptord restarts. |
| `nucleusd_receptor_ringbuf_dropped` | gauge | `node` | Latest `ringbuf_events_dropped` the node's receptord reported. |
| `nucleusd_receptor_grpc_batches_dropped` | gauge | `node` | Latest `grpc_batches_dropped` reported. |
| `nucleusd_receptor_active_flow_entries` | gauge | `node` | Latest `active_flow_entries` reported (flow records in the latest window). |
| `nucleusd_workloads` | gauge | | Workloads currently held, after dropping those unseen for 10 minutes. |
| `nucleusd_endpoints_evicted_total` | counter | | Endpoints evicted by the 4096-per-workload cap. |
| `nucleusd_workloads_evicted_total` | counter | | Workloads evicted by the 10,000-workload cap (not by staleness). |

The three `nucleusd_receptor_*` values are receptord's own counters since
its load, so they are exported as gauges: they drop back to 0 when receptord
restarts. Alert on the value itself; a `delta()` over a range that spans a
receptord restart goes negative. They are absent for a node whose batches carried no
self-health.

Example queries:

```
# A node stopped streaming (no batch in 1 minute)
increase(nucleusd_batches_total[1m]) == 0

# Batches lost while nucleusd was unreachable
nucleusd_receptor_grpc_batches_dropped > 0

# Precursor events lost
nucleusd_receptor_ringbuf_dropped > 0
```

The other self-health fields (`tracked_cgroups`, `sock_ctx_misses`,
`flow_map_capacity`, `active_features`, ...) are only in
[`/v1/nodes`](api.md#get-v1nodes).
