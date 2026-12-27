# Autonoma technical documentation

Autonoma observes the network and resource behavior of workloads on Linux nodes
without modifying packets, sockets, or target processes. Two daemons make up
the system. `receptord` runs as a per-node agent that loads passive eBPF
tracing sensors, attributes every TCP and UDP flow to the socket owner's
cgroup, reads that cgroup's CPU, memory, and PSI accounting, and streams one
telemetry batch per window to `nucleusd` over gRPC. `nucleusd` aggregates those
batches in memory and serves them through a JSON API and a Prometheus metrics
endpoint.

The platform requirements live in [docs/SRS.md](../SRS.md) (revision r3). The
pages below describe what the repository implements today.

## Project status

### Implemented

| Area | Current behavior |
| --- | --- |
| Kernel sensors (15 passive eBPF programs) | Four required `tp_btf` programs track TCP state transitions (`tcp_set_state`), received segments, RTT, and zero-window edges (`tcp_probe`), TCP retransmissions (`tcp_retransmit`), and actionable packet drops (`skb_drop`, attached on Linux 5.17+ when kernel BTF exposes `kfree_skb` drop reasons). Eleven optional `fentry`/`fexit` trampoline programs cover UDP send and receive (`udp_sendmsg`, `udp_v6_sendmsg`, `udp_recv`), synchronous TCP `connect()` tracking and errors (`tcp_v4_conn_in`, `tcp_v6_conn_in`, `tcp_v4_connect`, `tcp_v6_connect`), send-path TCP counter snapshots (`tcp_sendmsg` on `tcp_sendmsg_locked`), and listen-queue overflows (`tcp_conn_req`, `tcp_v4_syn_recv`, `tcp_v6_syn_recv`). Arm64 kernels below 6.4 skip the optional trampoline groups cleanly. |
| Precursor signals and rate limiting | `receptord` emits all five precursor signal kinds (`CONNECT_FAILURE`, `ZERO_WINDOW_LOCAL`, `ZERO_WINDOW_REMOTE`, `SKB_DROP`, and `LISTEN_OVERFLOW`), bounded by a per-CPU token bucket (default 2,000 events/s per CPU, burst 256). |
| Harvest, attribution, and filtering | Userspace drains per-window flow maps via epoch flip, tracks cgroup v2 directories with Linux `inotify` (with a throttled rescan fallback), enriches workloads with node-scoped Kubernetes pod metadata, collects cgroup resource deltas, and applies `nucleusd` namespace and cgroup-prefix filter directives. |
| Transport and operational endpoints | `receptord` and `nucleusd` enforce mutual TLS 1.3 by default on the gRPC stream via kubelet-style `certificates.k8s.io/v1` CSR auto-rotation (`nucleusd --tls-auto` + `receptord --tls-csr`, with plaintext `--insecure` as an explicit development opt-in and static `--tls-ca`/`--tls-cert`/`--tls-key` files still supported). `receptord` splits windows at 256 KiB, keeps a bounded 64-batch queue during outages, serves `/healthz` and `/readyz` on `:9090`, and offers an optional local read-only Unix socket (`--diag-socket`) queried by `receptorctl` (`health`, `features`, `flows`). `nucleusd` serves `/v1/workloads`, `/v1/nodes`, `/metrics`, and `/healthz`. |
| Cluster deployment and test scripts | `deploy/k8s/` ships the default mTLS Kustomize deployment (`StatefulSet/nucleusd` with a `1Gi` PVC for SQLite WAL + CA persistence and `DaemonSet/receptord` with `--tls-csr`), and `deploy/k8s/overlays/insecure/` provides a plaintext development overlay. Scripts for `make e2e` and `make bench` live in `scripts/`. |

### Not implemented

- Authentication or TLS on `nucleusd`'s read-only HTTP API (`:8080`).
- Persistence, high availability, or anomaly scoring in `nucleusd`.
- An automated CI pipeline (`.github/workflows/ci.yml`).

See [What the prototype leaves out](developer-guide/architecture.md#what-the-prototype-leaves-out)
for architectural scope details.

### Not yet run

We have not yet run the k3d end-to-end test (`make e2e`, which checks container
attribution, mTLS rejection, and clean BPF unload after a hard kill) or the
zero-impact benchmark (`make bench`). Their result tables in
[docs/mvp-e2e-results.md](../mvp-e2e-results.md) remain empty. We have run the
privileged Go test suite and the five-kernel compatibility matrix; see
[Kernel compatibility](reference/kernel-compatibility.md).

The Kubernetes manifests are built for throwaway k3d clusters only. Although
gRPC ingest uses mTLS by default, `nucleusd`'s HTTP API on port 8080 is
plaintext and unauthenticated, and the pods carry fixed 256 MiB memory limits.
Do not deploy these manifests to a shared cluster; see
[Security posture](user-guide/security.md).

## Start here

- [Getting started](getting-started.md) walks through building the images,
  running the k3d end-to-end test, inspecting the output, and cleaning up.
- [Telemetry](telemetry.md) explains what `receptord` measures, how each
  counter and precursor signal is derived, and where the limits lie.
- [Troubleshooting](troubleshooting.md) lists startup failures, missing-data
  symptoms, build errors, and their fixes.

## Developer guide

- [Overview](developer-guide/README.md)
- [Architecture](developer-guide/architecture.md)
- [Repository layout](developer-guide/repo-layout.md)
- [Build system](developer-guide/build-system.md)
- [BPF development](developer-guide/bpf-development.md)
- [Testing](developer-guide/testing.md)
- [Conventions](developer-guide/conventions.md)

## User guide

- [Overview](user-guide/README.md)
- [Deploying](user-guide/deploying.md)
- [Operating](user-guide/operating.md)
- [Reading the data](user-guide/reading-the-data.md)
- [Security posture](user-guide/security.md)

## Reference

- [Overview](reference/README.md)
- [Configuration](reference/configuration.md) documents CLI flags, environment
  variables, and Makefile targets.
- [HTTP API](reference/api.md)
- [Wire protocol](reference/wire-protocol.md)
- [BPF maps and ABI](reference/bpf-maps-and-abi.md)
- [eBPF and kernel jargon guide](reference/bpf-jargon.md) explains the BPF
  hooks, map types, verifier rules, and Linux socket terms used throughout the
  codebase.
- [Kernel compatibility](reference/kernel-compatibility.md)
- [Metrics](reference/metrics.md)
- [Glossary](reference/glossary.md)

## Other documents in the repository

- [docs/SRS.md](../SRS.md) contains the full Milestone 1 requirements (r3).
- [docs/phase0-gate.md](../phase0-gate.md) records the Phase-0 kernel matrix
  and toolchain verification findings.
- [docs/mvp-e2e-results.md](../mvp-e2e-results.md) is the runbook for `make e2e`
  and `make bench`, along with their empty result tables.
- [docs/superpowers/plans/](../superpowers/plans/) holds the Phase-0, MVP, and
  hardening implementation plans.
