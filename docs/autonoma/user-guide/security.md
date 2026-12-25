# Security posture

Mutual TLS 1.3 protects the gRPC ingest stream by default, but the bundled manifests still target disposable k3d clusters. The read-only HTTP API on port 8080 is plaintext and unauthenticated across the whole cluster, and we have not yet run `make e2e`, `make bench`, or k3s verification of the `RuntimeDefault` seccomp profile. Do not deploy these manifests to a shared or production cluster without restricting access to port 8080 and completing cluster validation.

## Current surfaces

| Surface | Current state |
| --- | --- |
| gRPC ingest from `receptord` to `nucleusd` (port 7443) | Mutual TLS 1.3 by default (`deploy/k8s`). `nucleusd` requires and verifies a client certificate signed by `autonoma-ca`; `receptord` verifies `nucleusd`'s server certificate against `autonoma-ca` and checks `--tls-server-name` (`nucleusd.autonoma-system.svc`). Both binaries refuse to start unless given either all three `--tls-*` flags or an explicit `--insecure` flag (enforced via `agent.ErrTransportMode` on `receptord` and CLI validation on both daemons). The in-cluster `autonoma-certgen` Job manages `autonoma-ca`, `autonoma-ca-key` (never mounted by workloads), `nucleusd-tls` (`serverAuth`), and `receptord-tls` (`clientAuth`), and `scripts/gen-certs.sh` offers a local OpenSSL alternative. Leaf certificates reload automatically when rotated; CA rotation requires restarting both daemons. Plaintext gRPC is opt-in through `deploy/k8s/overlays/insecure/` and logs a warning on both daemons at startup. |
| HTTP API and `/metrics` on `nucleusd` (port 8080) | Plaintext and unauthenticated, open to every source in the default `NetworkPolicy`. Serves cluster-wide workload connectivity: remote peers, ports, byte and packet counts, retransmits, precursor signals, pod and container names, and cgroup resource usage. Anyone who can reach port 8080 can read every workload's connectivity across the cluster. |
| `receptord` health probes (port 9090) | Plain HTTP (`GET /healthz` and `GET /readyz` only) bound by `--health-listen=:9090`. Returns only short fixed status strings (`ok`, `starting`, `stopping`, `startup did not finish`, `harvest loop stalled`) with no telemetry payload. |
| Optional diagnostic Unix socket (`--diag-socket`) | Disabled by default in the DaemonSet. When enabled, `receptord` creates the parent directory with mode `0700` and the Unix socket with mode `0600`, serving read-only node-local diagnostics (`health`, `features`, `flows`) for `receptorctl`. |
| NetworkPolicy `nucleusd-ingress` | Second layer on top of mTLS: restricts TCP 7443 to pods carrying `receptord`'s labels in `autonoma-system`, while leaving TCP 8080 open for `kubectl port-forward`, kubelet probes, and Prometheus. Only enforced on CNIs with a network policy controller (k3s ships kube-router; standalone flannel ignores policies). |
| `receptord` privileges | UID 0 with `CAP_BPF` and `CAP_PERFMON` only, `privileged: false`, `allowPrivilegeEscalation: false`, read-only root filesystem, `RuntimeDefault` seccomp profile (not yet tested on k3s), and read-only `hostPath` mounts of `/sys/kernel/btf` and `/sys/fs/cgroup`. `CAP_BPF` and `CAP_PERFMON` are broad capabilities that permit loading kernel tracing programs; `receptord` enforces a strict program whitelist in userspace, but the kernel capability boundary itself remains wide. |
| `receptord` RBAC | Cluster-wide `get`, `list`, and `watch` on `pods` for the node-scoped pod informer (`--kube=auto`). Running with `--kube=none` needs no Kubernetes RBAC. |
| `autonoma-certgen` Job | Non-root (UID/GID 65532), no capabilities, read-only root filesystem, `RuntimeDefault` seccomp. Uses a namespace-scoped Role with `get`, `create`, and `update` on `secrets` in `autonoma-system` only, keeping `autonoma-ca-key` out of both workload pods. |
| `nucleusd` Deployment | Non-root (UID/GID 65532, `fsGroup: 65532`), no capabilities, no service account token, read-only root filesystem, `RuntimeDefault` seccomp profile. |

## Built-in guardrails

`abi.CheckWhitelist` inspects the embedded eBPF ELF object at parse time and again right before loading into the kernel. It rejects any program that is not a `TracePoint` or a `Tracing` program attached via `fentry`, `fexit`, or `tp_btf`, rejects any kfunc call, and blocks both mutating helpers (`bpf_override_return`, `bpf_send_signal`, `bpf_probe_write_user`, `bpf_setsockopt`, `bpf_sock_ops_cb_flags_set`) and current-task or skb cgroup helpers (`bpf_get_current_cgroup_id`, `bpf_get_current_ancestor_cgroup_id`, `bpf_skb_cgroup_id`, `bpf_skb_ancestor_cgroup_id`). Every hook stays strictly passive and derives socket ownership from `sk->sk_cgrp_data.cgroup->kn->id` so attribution remains safe in softirq context.

Every attached program uses a file-descriptor-backed `bpf_link` and pins nothing to `bpffs`. If `receptord` exits cleanly, crashes, or receives `SIGKILL`, the kernel closes the descriptors, detaches every sensor, and frees all maps with no leftover kernel state.

Memory usage is bounded across both kernel and userspace. In `receptord`, `--flow-map-mem-budget` caps the two per-CPU flow maps (default 128 MiB), the precursor ring buffer is fixed at 512 KiB, the userspace event buffer holds 4,096 events, and the gRPC send queue holds 64 batches. In `nucleusd`, the in-memory store caps retention at 10,000 workloads across all nodes, 4,096 endpoints per workload, 32 signals per workload, and a 10-minute idle TTL.

## What remains open

- The MVP leaves `nucleusd`'s HTTP API on port 8080 plaintext and unauthenticated for read-only in-cluster use. Place port 8080 behind a tighter `NetworkPolicy`, an authenticating proxy, or a service mesh before deploying into any shared environment.
- We have not yet run `make e2e`, `make bench`, or k3s validation of the `RuntimeDefault` seccomp profile on `receptord`.
- Live certificate reloading covers leaf certificates (`nucleusd-tls` and `receptord-tls`) only. Replacing `autonoma-ca` requires restarting `nucleusd` and `receptord`.
- Automated CI workflows (`.github/workflows`) running the eBPF whitelist check, `make ebpf-verify` byte-identity check, and privileged tests have not been added to the repository yet.
