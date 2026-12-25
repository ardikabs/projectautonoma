# Deploying

> **k3d and MVP only.** Mutual TLS 1.3 protects gRPC ingest by default, but the manifests in `deploy/k8s` still target disposable clusters: the read-only HTTP API on port 8080 is plaintext and unauthenticated across the whole cluster, and the pod memory limit is fixed at 256 MiB. Do not apply them to a shared cluster. See [Security posture](security.md).

## Manifest layout in `deploy/k8s`

`deploy/k8s/kustomization.yaml` is an entry point that builds `deploy/k8s/base/`, placing every object in the `autonoma-system` namespace with mTLS 1.3 enabled on the gRPC stream:

| File under `deploy/k8s/base/` | Objects |
| --- | --- |
| `namespace.yaml` | Namespace `autonoma-system`, labelled `pod-security.kubernetes.io/enforce: privileged`. |
| `certgen.yaml` | ServiceAccount, namespace-scoped Role and RoleBinding, and one-shot Job `autonoma-certgen` (`autonoma-certgen:dev`) that idempotently creates and renews the four mTLS Secrets. |
| `nucleusd.yaml` | Deployment `nucleusd` (1 replica) and ClusterIP Service `nucleusd` exposing `grpc` (7443) and `http` (8080). |
| `receptord.yaml` | ServiceAccount `receptord`, ClusterRole and ClusterRoleBinding `autonoma-receptord`, and DaemonSet `receptord`. |
| `networkpolicy.yaml` | NetworkPolicy `nucleusd-ingress`. |

For local development or troubleshooting without certificates, `deploy/k8s/overlays/insecure/` removes `autonoma-certgen` (its Job and RBAC) and the TLS Secret volumes, and switches both daemons to `--insecure` plaintext gRPC. Both daemons log a warning at startup in that mode.

The manifests reference local `:dev` images built by `make images` (`receptord:dev`, `nucleusd:dev`, and `autonoma-certgen:dev`) with `imagePullPolicy: IfNotPresent`, so import them into your k3d cluster before applying:

```
make images
k3d image import receptord:dev nucleusd:dev autonoma-certgen:dev -c autonoma-e2e
kubectl --context k3d-autonoma-e2e apply -k deploy/k8s
kubectl --context k3d-autonoma-e2e -n autonoma-system wait --for=condition=complete job/autonoma-certgen --timeout=120s
kubectl --context k3d-autonoma-e2e -n autonoma-system rollout status deploy/nucleusd
kubectl --context k3d-autonoma-e2e -n autonoma-system rollout status ds/receptord
```

`make e2e` automates this sequence and runs end-to-end assertions against a throwaway k3d cluster (we have not run `make e2e` yet). To inspect the rendered manifests without a cluster, run `kustomize build deploy/k8s` or `kustomize build deploy/k8s/overlays/insecure`.

Rebuilt `:dev` images keep the same tag, so running pods continue using the old image until you restart them:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system rollout restart deploy/nucleusd ds/receptord
```

## mTLS certificates

By default, the `autonoma-certgen` Job manages four Secrets in `autonoma-system`:

| Secret | Type and keys | Mounted by |
| --- | --- | --- |
| `autonoma-ca` | `Opaque` (`ca.crt`) | `nucleusd` and `receptord` |
| `autonoma-ca-key` | `Opaque` (`ca.key`) | Neither workload (used only by `autonoma-certgen`) |
| `nucleusd-tls` | `kubernetes.io/tls` (`tls.crt`, `tls.key`) | `nucleusd` (`serverAuth`, SANs for `nucleusd` in `autonoma-system`) |
| `receptord-tls` | `kubernetes.io/tls` (`tls.crt`, `tls.key`) | `receptord` (`clientAuth`, CN `receptord`) |

`autonoma-certgen` is idempotent: re-running it does nothing while the CA (valid for 2 years) is healthy and leaf certificates (valid for 90 days) have more than 30 days remaining. Delete the completed Job and re-apply `deploy/k8s` to run a renewal check. Both `nucleusd` and `receptord` re-read their leaf certificate and key files when the files change (checking at most once every 30 seconds), so rotating `nucleusd-tls` or `receptord-tls` requires no pod restart. Replacing the CA requires restarting both workloads because each daemon loads `ca.crt` once at startup.

If you prefer generating certificates locally with OpenSSL instead of running `autonoma-certgen`, `scripts/gen-certs.sh` writes ECDSA P-256 certificates into `.certs/` and can push `autonoma-ca`, `nucleusd-tls`, and `receptord-tls` directly to the `k3d-autonoma-e2e` context with `scripts/gen-certs.sh --apply` (use `--renew` to reissue leaves or `--force` to replace the CA).

## `receptord` DaemonSet

In `deploy/k8s/base/receptord.yaml`, the DaemonSet launches `receptord` with:

```
--nucleus=nucleusd.autonoma-system.svc:7443
--tls-server-name=nucleusd.autonoma-system.svc
--tls-ca=/etc/autonoma/ca/ca.crt
--tls-cert=/etc/autonoma/tls/tls.crt
--tls-key=/etc/autonoma/tls/tls.key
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
| `automountServiceAccountToken` | `true` | Provides credentials for the node-scoped pod informer (`--kube=auto`). |
| `readinessProbe` | `GET /readyz` on port `health` (9090), `timeoutSeconds: 2` | Returns 200 once the sensors load and a batch is built; returns 503 during startup and as soon as shutdown starts. |
| `livenessProbe` | `GET /healthz` on port `health` (9090), `initialDelaySeconds: 40`, `periodSeconds: 10`, `failureThreshold: 3`, `timeoutSeconds: 2` | Stays 200 for a 60-second startup grace period, then requires a harvest tick within `max(3 x flush interval, 5 s)` so kubelet restarts a wedged loop. |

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
| `tls` | Secret `receptord-tls` (`0400`) | `/etc/autonoma/tls` (read-only) | Provides the `receptord` client certificate and private key for mTLS. |
| `ca` | Secret `autonoma-ca` (`0400`) | `/etc/autonoma/ca` (read-only) | Provides the CA certificate used to verify `nucleusd`. |

`receptord` defaults `--cgroup-root` to `/host/sys/fs/cgroup` whenever that directory exists. A pod's own `/sys/fs/cgroup` is scoped to its private cgroup namespace and hides other pods on the node, so pod attribution and resource deltas break without the `host-cgroup` mount.

Both TLS Secret volumes mount as directories rather than `subPath` mounts so kubelet updates propagate to the live certificate reloader. Neither Secret is marked `optional`, so a missing Secret keeps the pod in `ContainerCreating` instead of letting it start without credentials.

### RBAC

With `--kube=auto` (the default), `receptord` builds an in-cluster Kubernetes client and runs a pod informer scoped to its own node (`spec.nodeName=<node>`). The ClusterRole grants read-only pod access:

```yaml
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list", "watch"]
```

The role is cluster-wide because pods run in every namespace. If the informer's initial list does not sync within 30 seconds, `receptord` exits; see [Pod cache sync timeout](../troubleshooting.md#pod-cache-sync-timeout). Pass `--kube=none` to run without pod metadata and without Kubernetes RBAC.

## `nucleusd` Deployment

In `deploy/k8s/base/nucleusd.yaml`, `nucleusd` starts with `--grpc-listen=:7443`, `--http-listen=:8080`, `--flush-interval=500ms`, `--tls-ca=/etc/autonoma/ca/ca.crt`, `--tls-cert=/etc/autonoma/tls/tls.crt`, and `--tls-key=/etc/autonoma/tls/tls.key`. It requires an explicit transport mode: either all three `--tls-*` flags (the default base manifest) or `--insecure` (via `deploy/k8s/overlays/insecure/`).

| Setting | Value |
| --- | --- |
| Pod security | `runAsNonRoot: true`, UID/GID 65532, `fsGroup: 65532` (for group-readable Secret mounts), seccomp `RuntimeDefault`. |
| Container security | `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, all capabilities dropped. |
| `automountServiceAccountToken` | `false` (`nucleusd` never contacts the Kubernetes API). |
| Secret volumes | `nucleusd-tls` at `/etc/autonoma/tls` and `autonoma-ca` at `/etc/autonoma/ca` (mode `0440`, read-only directories). |
| Probes | Readiness and liveness `GET /healthz` on port `http` (8080). |
| Resources | Requests 20m CPU and 64Mi memory; limit 256Mi memory. |

`nucleusd` keeps all aggregated state in memory. Restarting the pod clears all workloads, endpoint totals, and signals, and running more than one replica would split incoming node streams across separate in-memory stores.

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

- Build and push `receptord:dev`, `nucleusd:dev`, and `autonoma-certgen:dev` to a registry your nodes can pull from, and override `image` and `imagePullPolicy` in your own kustomize overlay.
- Verify that every node runs a supported Linux kernel with BTF and cgroup v2 ([Kernel compatibility](../reference/kernel-compatibility.md)).
- Confirm that the cluster CNI enforces `NetworkPolicy` and that port 8080 is not exposed to untrusted callers.
- Pin the target cluster explicitly in every `kubectl` command:

```
# WARNING: <your-context> must be a disposable test cluster.
# gRPC ingest uses mTLS by default, but the HTTP API on port 8080 is plaintext and unauthenticated.
kubectl --context <your-context> apply -k <your-overlay>
```
