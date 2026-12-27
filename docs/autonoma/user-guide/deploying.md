# Deploying

> **k3d and MVP only.** Mutual TLS 1.3 protects gRPC ingest by default, but the manifests in `deploy/k8s` still target disposable clusters: the read-only HTTP API on port 8080 is plaintext and unauthenticated across the whole cluster, and the pod memory limit is fixed at 256 MiB. Do not apply them to a shared cluster. See [Security posture](security.md).

## Manifest layout in `deploy/k8s`

`deploy/k8s/kustomization.yaml` is an entry point that builds `deploy/k8s/base/`, placing every object in the `autonoma-system` namespace with mTLS 1.3 enabled on the gRPC stream:

| File under `deploy/k8s/base/` | Objects |
| --- | --- |
| `namespace.yaml` | Namespace `autonoma-system`, labelled `pod-security.kubernetes.io/enforce: privileged`. |
| `nucleusd.yaml` | ServiceAccount `nucleusd`, Role/RoleBinding `autonoma-nucleusd-ca`, ClusterRole/ClusterRoleBinding `autonoma-nucleusd-csr`, StatefulSet `nucleusd` (1 replica, `1Gi` `ReadWriteOnce` PVC at `/var/lib/nucleusd` for SQLite WAL and CA persistence), headless Service `nucleusd-headless`, and ClusterIP Service `nucleusd` exposing `grpc` (7443) and `http` (8080). |
| `receptord.yaml` | ServiceAccount `receptord`, ClusterRole/ClusterRoleBinding `autonoma-receptord`, Role/RoleBinding `autonoma-receptord-ca`, and DaemonSet `receptord`. |
| `networkpolicy.yaml` | NetworkPolicy `nucleusd-ingress`. |

For local development or troubleshooting without certificates, `deploy/k8s/overlays/insecure/` switches `nucleusd` from `--tls-auto` to `--insecure` and `receptord` from `--tls-csr`/`--tls-server-name` to `--insecure` for plaintext gRPC. Both daemons log a warning at startup in that mode.

The manifests reference local `:dev` images built by `make images` (`receptord:dev` and `nucleusd:dev`) with `imagePullPolicy: IfNotPresent`, so import them into your k3d cluster before applying:

```
make images
k3d image import receptord:dev nucleusd:dev -c autonoma-e2e
kubectl --context k3d-autonoma-e2e apply -k deploy/k8s
kubectl --context k3d-autonoma-e2e -n autonoma-system rollout status statefulset/nucleusd
kubectl --context k3d-autonoma-e2e -n autonoma-system rollout status ds/receptord
```

`make e2e` automates this sequence and runs end-to-end assertions against a throwaway k3d cluster (we have not run `make e2e` yet). To inspect the rendered manifests without a cluster, run `kubectl kustomize deploy/k8s` or `kubectl kustomize deploy/k8s/overlays/insecure`.

Rebuilt `:dev` images keep the same tag, so running pods continue using the old image until you restart them:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system rollout restart statefulset/nucleusd ds/receptord
```

## mTLS certificates

By default, `deploy/k8s` uses kubelet-style `certificates.k8s.io/v1` CSR auto-rotation with no separate bootstrap Job or static leaf Secrets:

- `nucleusd` runs with `--tls-auto` and `--data-dir=/var/lib/nucleusd`. On first startup it creates an ECDSA P-256 CA (`ca.crt` and `ca.key`, valid for 2 years) persisted on its `1Gi` PVC, publishes only the public `ca.crt` into `Secret/autonoma-ca` in `autonoma-system`, signs and auto-rotates its own in-memory server certificate (default TTL 24 hours, SANs for `nucleusd` in `autonoma-system`), and watches/approves/signs CSRs for signer `autonoma.dev/receptord-client` submitted by `system:serviceaccount:autonoma-system:receptord`. The CA private key (`ca.key`) never leaves `/var/lib/nucleusd`.
- `receptord` runs with `--tls-csr` and `--tls-server-name=nucleusd.autonoma-system.svc`. It generates a per-node ECDSA P-256 key in memory, submits a `certificates.k8s.io/v1` CSR for `autonoma.dev/receptord-client`, rotates its client certificate automatically at 70% to 80% of lifetime, and reads `ca.crt` from `Secret/autonoma-ca` to verify `nucleusd`.

If you want to supply static PEM files instead (for example outside Kubernetes), both daemons still accept `--tls-ca`, `--tls-cert`, and `--tls-key` and reload rotated leaf certificate and key files at most once every 30 seconds. `scripts/gen-certs.sh` remains available as a local OpenSSL helper (and is used by `scripts/e2e-k3d.sh --other-ca` for mTLS rejection testing).

## `receptord` DaemonSet

In `deploy/k8s/base/receptord.yaml`, the DaemonSet launches `receptord` with:

```
--nucleus=nucleusd.autonoma-system.svc:7443
--tls-server-name=nucleusd.autonoma-system.svc
--tls-csr
--health-listen=:9090
--flow-map-mem-budget=134217728
```

The pod also sets `NODE_NAME` from `spec.nodeName`, which `receptord` uses as the default for `--node-name`. The optional local diagnostic Unix socket (`--diag-socket`, used by `receptorctl`) is left unset in the default DaemonSet. See [Configuration](../reference/configuration.md) for every flag.

Key pod settings:

| Setting | Value | Reason |
| --- | --- | --- |
| `hostNetwork`, `hostPID` | `false` | The eBPF sensors attach to kernel hooks rather than to a host network or PID namespace. |
| `priorityClassName` | `system-node-critical` | Keeps node telemetry scheduled ahead of regular workloads during node pressure. |
| `tolerations` | `operator: Exists` | Schedules one `receptord` pod on every node, including tainted control-plane nodes. |
| `updateStrategy` | RollingUpdate, `maxUnavailable: 1` | Replaces one node's agent at a time during rollouts. |
| `minReadySeconds` | 5 | Prevents a pod that loads sensors and immediately crashes from counting as available. |
| `terminationGracePeriodSeconds` | 10 | Gives the harvest loop and gRPC client time to stop cleanly; the kernel detaches links when the process exits. |
| `automountServiceAccountToken` | `true` | Provides credentials for the node-scoped pod informer (`--kube=auto`), CSR submission (`--tls-csr`), and watching `Secret/autonoma-ca`. |
| `startupProbe` | `GET /readyz` on port `health` (9090), `periodSeconds: 5`, `failureThreshold: 36`, `timeoutSeconds: 2` | Allows up to 180 s for PVC bind, CA/CSR issuance, pod-cache sync, BPF load, and the first batch before liveness checks start. |
| `readinessProbe` | `GET /readyz` on port `health` (9090), `timeoutSeconds: 2` | Returns 200 once the sensors load and a batch is built; returns 503 during startup and as soon as shutdown starts. |
| `livenessProbe` | `GET /healthz` on port `health` (9090), `periodSeconds: 10`, `failureThreshold: 3`, `timeoutSeconds: 2` | Requires a harvest tick within `max(3 x flush interval, 5 s)` after `startupProbe` passes so kubelet restarts a wedged loop. |

### Security context and capabilities

```yaml
securityContext:
  runAsUser: 0
  privileged: false
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
    add: ["BPF", "PERFMON"]
  seccompProfile:
    type: RuntimeDefault
```

Loading and attaching passive tracing eBPF programs requires `CAP_BPF` and `CAP_PERFMON`. The container drops every other capability and does not run privileged. It does not need `CAP_NET_ADMIN` because `receptord` attaches no cgroup or packet-mutating network programs. Running as UID 0 grants the process those two added capabilities; because of UID 0, the added capabilities, and the `hostPath` mounts, the `autonoma-system` namespace must allow the `privileged` Pod Security level.

`RuntimeDefault` seccomp should permit `bpf(2)` for processes holding `CAP_BPF`, though we have not tested `RuntimeDefault` on k3s yet. If a container runtime's default profile blocks `bpf(2)`, `receptord` fails to load with `EPERM`; see [Seccomp blocks bpf()](../troubleshooting.md#seccomp-blocks-bpf).

### Volumes

| Volume | Source | Mounted at | Purpose |
| --- | --- | --- | --- |
| `kernel-btf` | `hostPath` `/sys/kernel/btf` | `/sys/kernel/btf` (read-only) | Supplies the running kernel's BTF so `receptord` resolves kernel struct field offsets at startup. |
| `host-cgroup` | `hostPath` `/sys/fs/cgroup` | `/host/sys/fs/cgroup` (read-only) | Exposes the host cgroup v2 hierarchy so `receptord` maps cgroup IDs to pods and reads cgroup resource files. |

`receptord` defaults `--cgroup-root` to `/host/sys/fs/cgroup` whenever that directory exists. A pod's own `/sys/fs/cgroup` is scoped to its private cgroup namespace and hides other pods on the node, so pod attribution and resource deltas break without the `host-cgroup` mount.

### RBAC

With `--kube=auto` and `--tls-csr`, `receptord` uses an in-cluster Kubernetes client for its node-scoped pod informer (`spec.nodeName=<node>`), CSR auto-rotation, and reading `Secret/autonoma-ca`. ClusterRole `autonoma-receptord` grants:

```yaml
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests"]
    verbs: ["create", "get", "watch"]
```

Namespace-scoped Role `autonoma-receptord-ca` in `autonoma-system` grants `get` and `watch` on `Secret/autonoma-ca` only. The pod role is cluster-wide because pods run in every namespace. If the informer's initial list does not sync within 30 seconds, `receptord` exits; see [Pod cache sync timeout](../troubleshooting.md#pod-cache-sync-timeout). Pass `--kube=none` (with static TLS flags or `--insecure`) to run without pod metadata and without Kubernetes RBAC.

## `nucleusd` StatefulSet

In `deploy/k8s/base/nucleusd.yaml`, `nucleusd` starts with `--grpc-listen=:7443`, `--http-listen=:8080`, `--flush-interval=500ms`, `--data-dir=/var/lib/nucleusd`, and `--tls-auto`. It requires an explicit transport mode: `--tls-auto` (the default base manifest), all three static `--tls-*` flags, or `--insecure` (via `deploy/k8s/overlays/insecure/`).

| Setting | Value |
| --- | --- |
| Pod security | `runAsNonRoot: true`, UID/GID 65532, `fsGroup: 65532` (makes the PVC writable by the non-root user), seccomp `RuntimeDefault`. |
| Container security | `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, all capabilities dropped. |
| `automountServiceAccountToken` | `true` (`--tls-auto` publishes `Secret/autonoma-ca` and approves/signs `receptord` CSRs). |
| Storage | `1Gi` `ReadWriteOnce` `volumeClaimTemplate` (`data`) mounted at `/var/lib/nucleusd` for SQLite WAL persistence and the CA files (`ca.crt`, `ca.key`). |
| RBAC | Role `autonoma-nucleusd-ca` (`create` on `secrets`, `get`/`update` on `Secret/autonoma-ca`); ClusterRole `autonoma-nucleusd-csr` (`get`/`list`/`watch` on CSRs, `update` on approval/status, `approve`/`sign` on `autonoma.dev/receptord-client`). |
| Probes | Startup (`GET /healthz`, 5s period, 24 failures for up to 120s), readiness, and liveness `GET /healthz` on port `http` (8080). |
| Resources | Requests 20m CPU and 64Mi memory; limit 256Mi memory. |

`nucleusd` runs as a single replica with SQLite WAL persistence on `/var/lib/nucleusd`, so workload history and the CA survive pod restarts. Running more than one replica is not supported.

## NetworkPolicy

`nucleusd-ingress` selects the `nucleusd` pod and enforces two ingress rules:

- TCP 7443 (gRPC ingest) is accepted only from pods labelled `app.kubernetes.io/name: receptord` and `app.kubernetes.io/part-of: autonoma` in `autonoma-system`. This acts as a second layer on top of mTLS: a pod in another namespace is dropped at the network layer, and a spoofed pod carrying those labels in `autonoma-system` still fails the TLS 1.3 handshake without a CA-signed client certificate.
- TCP 8080 (HTTP API and `/metrics`) is open to every source so `kubectl port-forward`, kubelet probes, and an in-cluster Prometheus scraper can reach it.

A `NetworkPolicy` takes effect only when the cluster's CNI or network policy controller enforces it. k3s (and k3d) includes kube-router's policy controller, whereas CNIs such as standalone flannel silently ignore network policies.

## Memory sizing and `--flow-map-mem-budget`

The Linux kernel charges BPF map allocations to the memory cgroup of the process that creates the maps, so `receptord`'s container memory limit must cover both its Go heap and its BPF maps. The two epoch flow maps (`FLOW_STATS_0` and `FLOW_STATS_1`) are `LRU_PERCPU_HASH` maps that preallocate a 72-byte value per entry for every possible CPU:

```
flow map memory = 2 maps x entries x 72 B x possible CPUs
```

At the full 32,768 entries per map, that equals 4,718,592 bytes (4.5 MiB) per possible CPU. Before loading the BPF collection, `receptord` sizes both maps to:

```
entries = min(32768, floor(budget / (144 B x possible CPUs))), with a floor of 1024
```

Here `budget` is `--flow-map-mem-budget` (default and DaemonSet value `134217728`, or 128 MiB):

| Possible CPUs | Entries per map | Flow map memory |
| --- | --- | --- |
| Up to 28 | 32,768 | At most 126 MiB |
| 64 | 14,563 | About 128 MiB |
| 128 | 7,281 | About 128 MiB |
| 910 | 1,024 | 127.97 MiB |
| 911 and above | 1,024 (floor) | Exceeds budget; `receptord` logs a warning |

The kernel allocates per-CPU maps for *possible* CPUs (`/sys/devices/system/cpu/possible`), not just online CPUs. When the 1,024-entry floor overrides the budget, `receptord` logs `flow map memory budget is below the minimum capacity: using the minimum, above the budget` along with `flow_map_mem_budget`, `possible_cpus`, and `flow_map_capacity`.

The DaemonSet's 256Mi memory limit budgets for a 96 MiB process RSS target, 128 MiB of flow maps, the 512 KiB `PRECURSOR_EVENTS` ring buffer, and headroom for on-demand `SOCK_CTX` storage (64 bytes per tracked socket) plus kernel per-entry map overhead. With the default budget, 256Mi covers up to roughly 900 possible CPUs. If you raise `--flow-map-mem-budget`, raise the container memory limit alongside it. You can confirm the active capacity in the `receptord started` log line (`flow_map_capacity`) or via `/v1/nodes` (`self_health.flow_map_capacity`).

We have not measured the 96 MiB RSS target or the map headroom on k3d yet; `make bench` has not been run and will measure RSS (`memory.stat` `anon`) once executed.

> **Specification note:** The design specification estimates full capacity up to 27 CPUs and roughly 6,900 entries on 128 CPUs. The formula as implemented yields 28 CPUs and 7,281 entries for a 128 MiB (134,217,728-byte) budget.

## Deploying outside k3d

There is no supported production deployment path outside k3d yet. If you experiment on another disposable cluster:

- Build and push `receptord:dev` and `nucleusd:dev` to a registry your nodes can pull from, and override `image` and `imagePullPolicy` in your own kustomize overlay.
- Verify that every node runs a supported Linux kernel with BTF and cgroup v2 ([Kernel compatibility](../reference/kernel-compatibility.md)).
- Confirm that the cluster CNI enforces `NetworkPolicy` and that port 8080 is not exposed to untrusted callers.
- Pin the target cluster explicitly in every `kubectl` command:

```
# WARNING: <your-context> must be a disposable test cluster.
# gRPC ingest uses mTLS by default, but the HTTP API on port 8080 is plaintext and unauthenticated.
kubectl --context <your-context> apply -k <your-overlay>
```
