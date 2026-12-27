<div align="center">
  <img src="docs/assets/autonoma-logo.svg" alt="Autonoma logo" width="160" />
  <h1>Autonoma</h1>
  <p><em>Passive Linux eBPF kernel sensing today, autonomic stability tomorrow.</em></p>
</div>

Autonoma is a passive Linux eBPF telemetry system for Kubernetes workloads. It pairs a per-node data-plane DaemonSet (`receptord`) with a single-instance control plane (`nucleusd`), built with Rust `aya-ebpf` in kernel space and Go `cilium/ebpf` in userspace.

The name comes from the biological autonomic nervous system, which senses internal and external changes to keep an organism stable without manual intervention. In Autonoma, `receptord` acts as the peripheral sensory receptors and `nucleusd` as the central nucleus.

## Components

| Component | Role |
| --- | --- |
| `receptord` | Runs 15 passive eBPF tracing sensors (`tp_btf` plus optional `fentry`/`fexit` trampolines), attributes sockets safely from softirq context via cgroup v2 (`sk->sk_cgrp_data`), collects CPU/memory/PSI resource deltas, applies per-CPU precursor rate limiting, serves `/healthz` and `/readyz` on `:9090`, and exposes an optional read-only diagnostic socket (`--diag-socket`). |
| `nucleusd` | Single-instance control plane with mTLS gRPC ingest on `:7443`, a read-only HTTP API and Prometheus `/metrics` on `:8080`, embedded pure-Go SQLite WAL persistence on a PVC, and an internal CA with Kubernetes `certificates.k8s.io/v1` CSR auto-rotation (`autonoma.dev/receptord-client`). |
| `receptorctl` | Local CLI for querying `receptord`'s read-only diagnostic Unix socket (`health`, `features`, `flows`). |

## Requirements

- Linux `>= 5.15` (`x86_64`) or `>= 6.4` (`arm64`) with BTF (`/sys/kernel/btf/vmlinux`) and cgroup v2 (`arm64 < 6.4` skips optional `fentry`/`fexit` sensors and keeps `tp_btf` active).
- `CAP_BPF` and `CAP_PERFMON` (no `CAP_NET_ADMIN`, `privileged: false`).
- Kubernetes `>= 1.19` (for `certificates.k8s.io/v1` CSR auto-rotation).

## Quick Commands

```sh
# Unit tests (Go + BPF-side logic crate, run inside the dev container)
make test

# Privileged BPF tests (requires root, host BTF, and cgroup v2)
make test-priv

# Build static Linux binaries into bin/
make build

# Build local container images (receptord:dev, nucleusd:dev)
make images

# Build multi-arch container images with buildx
make images-buildx

# Deploy default mTLS manifests (or plaintext dev overlay)
kubectl apply -k deploy/k8s
kubectl apply -k deploy/k8s/overlays/insecure

# Run the k3d end-to-end test (creates and deletes a throwaway cluster)
make e2e
```

## Documentation

- [Technical docs](docs/autonoma/README.md)
- [Getting started](docs/autonoma/getting-started.md)
- [eBPF and kernel jargon](docs/autonoma/reference/bpf-jargon.md)
- [SRS (r3)](docs/SRS.md)
- [Phase-0 kernel matrix](docs/phase0-gate.md)

## Status

Prototype stage (Milestone 1 passive observation). `nucleusd`'s HTTP endpoint on `:8080` is plaintext and unauthenticated, so deploy only to non-production or isolated clusters.
