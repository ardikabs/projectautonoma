# User guide

This guide covers deploying Autonoma on Kubernetes, operating the `receptord` node agent and `nucleusd` control plane, querying workload telemetry, and reviewing the current security boundaries.

The bundled Kubernetes manifests target disposable k3d clusters for the MVP. Mutual TLS 1.3 protects the gRPC ingest stream by default via kubelet-style `certificates.k8s.io/v1` CSR auto-rotation (`nucleusd --tls-auto` and `receptord --tls-csr`), while the read-only HTTP API on port 8080 remains plaintext and unauthenticated and the pod memory limit is fixed at 256 MiB. Read [Security posture](security.md) before applying these manifests outside a local test cluster.

## Where to start

Read the pages in order if you are bringing up a cluster for the first time, or jump straight to the task you need:

| Page | What it covers |
| --- | --- |
| [Deploying](deploying.md) | Kustomize layout (`deploy/k8s/base/` and `overlays/insecure/`), mTLS CSR auto-rotation (`nucleusd --tls-auto` and `receptord --tls-csr`), `StatefulSet/nucleusd` PVC persistence, security contexts and capabilities, health probes, RBAC, `NetworkPolicy`, and `--flow-map-mem-budget` sizing. |
| [Operating](operating.md) | Structured logs for both daemons, `/healthz` and `/readyz` probes, node self-health, local inspection with `receptorctl`, restart behavior, and kernel support including degraded `tp_btf`-only mode on arm64 kernels older than 6.4. |
| [Reading the data](reading-the-data.md) | Practical `curl` and `jq` queries against `nucleusd` for outbound and inbound endpoints, TCP retransmits, failed connects, all five precursor signal kinds, cgroup resource deltas, and node health metrics. |
| [Security posture](security.md) | Every exposed network and host surface, built-in eBPF and memory guardrails, and the remaining gaps before shared or production use. |

If something fails during startup or data looks incomplete, check [Troubleshooting](../troubleshooting.md). For complete flag lists and JSON schemas, see [Configuration](../reference/configuration.md) and [HTTP API](../reference/api.md).
