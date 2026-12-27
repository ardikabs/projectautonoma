# Troubleshooting

This guide pairs common Autonoma failures with their causes and fixes. Log
excerpts use Go's `slog` text format (`level=... msg=... key=value`), with
`<...>` marking variable values. Commands pin `--context k3d-autonoma-e2e`; if
you are inspecting another cluster, substitute your own context and read
[Security posture](user-guide/security.md) first.

Start by reading `receptord`'s logs:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system logs ds/receptord
kubectl --context k3d-autonoma-e2e -n autonoma-system logs ds/receptord --previous   # after a crash
```

Messages printed by `scripts/e2e-k3d.sh` itself (`jq is required`, `dev image
... not found`, `nucleusd is not reachable on 127.0.0.1:18080`, and so on) are
documented in [docs/mvp-e2e-results.md](../mvp-e2e-results.md#troubleshooting).

## receptord exits at startup

### Missing CAP_BPF or CAP_PERFMON

The pod crash-loops with:

```
level=ERROR msg="receptord failed" err="load sensors: CAP_BPF and CAP_PERFMON required: load collection: <...>: operation not permitted"
```

You may see `attach program <name>: ...` instead of `load collection`.

`bpfload` wraps every `EPERM` from a `bpf()` syscall with
`CAP_BPF and CAP_PERFMON required` (`bpfload.ErrMissingCaps`). Either the
container lacks those capabilities, or a seccomp profile (next section) or LSM
denied the syscall.

Verify the container's security context:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system get ds receptord \
  -o jsonpath='{.spec.template.spec.containers[0].securityContext}'
```

Confirm `runAsUser: 0` and `capabilities.add: ["BPF", "PERFMON"]`. If both are
present, test the seccomp profile next. Do not switch to `privileged: true`
without recording why.

### Seccomp blocks bpf()

If the pod hits the same `EPERM` error despite holding `CAP_BPF` and
`CAP_PERFMON`, or `make e2e` aborts suggesting `E2E_SECCOMP=Unconfined`, the
container runtime's `RuntimeDefault` seccomp profile is blocking `bpf(2)`.
containerd's default profile should allow `bpf(2)` for a holder of `CAP_BPF`,
but we have not tested this on k3s yet.

Test by changing only the seccomp profile:

```
E2E_SECCOMP=Unconfined make e2e
```

On an already running cluster, patch the DaemonSet directly:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system patch ds receptord --type=json \
  -p '[{"op":"replace","path":"/spec/template/spec/containers/0/securityContext/seccompProfile/type","value":"Unconfined"}]'
```

If that unblocks sensor loading, update `seccompProfile.type: Unconfined` in
`deploy/k8s/base/receptord.yaml` with a comment explaining why, and record the
finding in [docs/mvp-e2e-results.md](../mvp-e2e-results.md). If `EPERM`
persists, look for missing capabilities or an LSM policy.

### BTF missing

Either the pod stays stuck in `ContainerCreating` with a mount error for
`kernel-btf` (the `hostPath` volume requires `type: Directory`), or `receptord`
exits with:

```
level=ERROR msg="receptord failed" err="load kernel BTF: <...>"
```

This happens when the kernel was compiled without `CONFIG_DEBUG_INFO_BTF=y` or
`/sys/kernel/btf` is not mounted into the container. Run on a kernel that
provides `/sys/kernel/btf/vmlinux` (standard Ubuntu 22.04 and Debian 12 kernels
include it). `receptord` has no BTF-less fallback.

### A kernel field does not resolve

`receptord` exits with `err="resolve kernel layout: <root>.<path>: <...>"`,
listing one failing field per line (for example, `sock.sk_cgrp_data.cgroup: no
member "cgroup" in struct sock_cgroup_data`).

Every one of the 28 fields in `KernelLayout` is mandatory, so a kernel struct
change that renames or removes a member stops startup. Run on a supported
kernel ([Kernel compatibility](reference/kernel-compatibility.md)), or update
`internal/kernlayout` to support the new kernel layout.

### Pod cache sync timeout

Roughly 30 seconds after startup, `receptord` exits with:

```
level=ERROR msg="receptord failed" err="watch pods (timeout 30s): podmeta: pod cache for node \"<node>\" did not sync: context canceled"
```

Client-go errors usually appear just above it, such as `pods is forbidden: User
"system:serviceaccount:autonoma-system:receptord" cannot list resource "pods"`.
The node-scoped pod informer (`--kube=auto`) could not list pods because RBAC
is missing, the API server is unreachable, or no service account token is
mounted.

Inspect the ClusterRole and binding:

```
kubectl --context k3d-autonoma-e2e auth can-i list pods \
  --as=system:serviceaccount:autonoma-system:receptord --all-namespaces
kubectl --context k3d-autonoma-e2e get clusterrole autonoma-receptord -o yaml
kubectl --context k3d-autonoma-e2e get clusterrolebinding autonoma-receptord -o yaml
```

The role must grant `get`, `list`, and `watch` on `pods` to service account
`receptord` in `autonoma-system`, and the pod must set
`automountServiceAccountToken: true`. Pass `--kube=none` if you want to run
without Kubernetes metadata. If you see `podmeta: node name is empty` earlier
in startup, set `NODE_NAME` or `--node-name`.

### Flag, TLS, and listener errors

Flag validation errors exit with status 2; runtime listener or TLS file errors
exit with status 1:

| Error | Cause and fix |
| --- | --- |
| `receptord: --nucleus is required` | Pass `--nucleus=<host>:<port>`. |
| `receptord: no transport security configured: set --tls-ca, --tls-cert and --tls-key, --tls-csr, or --insecure for plaintext gRPC` | Choose a transport mode explicitly: pass `--tls-csr` (default in Kubernetes), supply all three `--tls-*` flags, or pass `--insecure` for plaintext dev clusters. |
| `receptord: --insecure cannot be combined with --tls-csr` or `--insecure cannot be combined with --tls-ca, --tls-cert or --tls-key` | Remove `--insecure` or remove the TLS flags; the modes are mutually exclusive. |
| `receptord: --tls-csr cannot be combined with --tls-cert or --tls-key` | Remove `--tls-cert`/`--tls-key` when using `--tls-csr` (`--tls-ca` is allowed as an optional CA override). |
| `receptord: --tls-csr requires --kube=auto` | Use `--kube=auto` when `--tls-csr` is enabled. |
| `receptord: incomplete TLS configuration: missing <flags> ...` | Provide all three of `--tls-ca`, `--tls-cert`, and `--tls-key`. |
| `receptord: --tls-server-name must not be empty` | Keep the default (`nucleusd.autonoma-system.svc`) or set the DNS name present on `nucleusd`'s certificate. |
| `receptord: --kube is "<value>", want "auto" or "none"` | Use `--kube=auto` or `--kube=none`. |
| `receptord: --flow-map-mem-budget must be positive` | Pass a positive byte budget (default `134217728`). |
| `err="load TLS files: ..."` | One of `--tls-ca`, `--tls-cert`, or `--tls-key` is unreadable or invalid PEM (static-file mTLS mode). Verify the configured file paths and permissions. |
| `err="listen for health probes: ..."` | `--health-listen` (default `:9090`) could not bind, usually because another process owns the port. Pick another port or pass `--health-listen=""` to disable probes. |
| `err="diagnostic socket: ..."` | `--diag-socket` points to a missing or unwritable directory. Create the parent directory or omit `--diag-socket`. |

See [Configuration](reference/configuration.md#receptord-flags) for the full
flag reference.

## nucleusd exits at startup

`nucleusd` exits with status 2 if its transport mode is missing or
contradictory:

```
nucleusd: no transport security configured: set --tls-ca, --tls-cert and --tls-key, --tls-auto, or --insecure for plaintext gRPC
```

It also exits 2 if `--tls-auto` is missing `--data-dir`, if modes are combined
(`--insecure`, `--tls-auto`, or static `--tls-*`), or on `incomplete TLS
configuration: missing ...`. It exits 1 if `--tls-auto` lacks in-cluster
Kubernetes config or if a configured static PEM file is missing or malformed.

The default deployment in `deploy/k8s/base/nucleusd.yaml` runs `StatefulSet/nucleusd`
with `--tls-auto` and `--data-dir=/var/lib/nucleusd` on a `1Gi` PVC, creating
its CA on disk and publishing only `ca.crt` into `Secret/autonoma-ca`. Check
the StatefulSet, PVC, Secret, and CSRs if startup stalls:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system get statefulset,pvc,secret autonoma-ca
kubectl --context k3d-autonoma-e2e -n autonoma-system logs statefulset/nucleusd
kubectl --context k3d-autonoma-e2e get csr
```

For a plaintext development deployment without certificates, apply
`deploy/k8s/overlays/insecure` (or pass `--insecure` explicitly to both
`nucleusd` and `receptord`). See
[Configuration](reference/configuration.md#nucleusd-flags).

## Optional trampoline sensors skipped (arm64 below 6.4)

On arm64 kernels older than 6.4, no UDP endpoints, synchronous connect errors,
or listen-overflow signals appear, and the UDP/53 checks in `make e2e` fail.
`receptord` logs warnings for every optional trampoline program it skips:

```
level=WARN msg="optional sensor skipped: the kernel cannot attach it" program=udp_recv
level=WARN msg="optional sensor skipped: the kernel cannot attach it" program=udp_sendmsg
level=WARN msg="optional sensor skipped: the kernel cannot attach it" program=udp_v6_sendmsg
```

The same warning fires for `tcp_v4_connect`, `tcp_v6_connect`, `tcp_sendmsg`,
`tcp_conn_req`, `tcp_v4_syn_recv`, and `tcp_v6_syn_recv`, and `receptord
started` lists all nine under `skipped`.

Arm64 kernels before 6.4 lack ftrace direct calls for BPF trampolines and reject
`fentry`/`fexit` attachments with `ENOTSUPP` (524), which appears as
`create raw tracepoint: not supported`. The four `tp_btf` sensors
(`tcp_set_state`, `tcp_probe`, `tcp_retransmit`, and `skb_drop` on Linux >=
5.17) stay active. To get full sensor coverage, run on arm64 Linux 6.4 or newer
or on x86_64. See
[Kernel compatibility](reference/kernel-compatibility.md#the-arm64-fentry-limit).

## nucleusd unreachable

`receptord` logs repeated warnings with exponential backoff from 500 ms up to
30 s:

```
level=WARN msg="telemetry stream down" target=nucleusd.autonoma-system.svc:7443 err="<...>" retry_in=<...>
```

Once connectivity returns, `/v1/nodes` shows `grpc_batches_dropped` above 0 and
`nucleusd_receptor_grpc_batches_dropped` rises.

Common causes are a crashed `nucleusd` pod, a Service with no ready endpoints,
a label mismatch against `NetworkPolicy/nucleusd-ingress`, DNS failure, or a
TLS handshake error (for example a wrong `--tls-server-name`, an expired leaf
certificate, or a CA mismatch against `Secret/autonoma-ca`).
While disconnected, `receptord` keeps harvesting and retains the newest 64
batches in memory (32 s at 500 ms, or less when windows split), overwriting
older batches and counting them in `grpc_batches_dropped`.

Check `nucleusd`'s pods, logs (look for `tls handshake failed`), and network
policy:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system get pods,endpoints -l app.kubernetes.io/name=nucleusd
kubectl --context k3d-autonoma-e2e -n autonoma-system logs statefulset/nucleusd
kubectl --context k3d-autonoma-e2e -n autonoma-system get networkpolicy nucleusd-ingress -o yaml
```

`receptord` reconnects automatically once the fault clears. In default
`--tls-auto`/`--tls-csr` mode leaf certificates rotate automatically in memory
(in static-file mode they reload within 30 seconds without restarting); a CA
change still requires a restart. Dropped batches are not replayed.

## The data looks wrong

### Empty pod metadata

When workloads show missing `cgroup_path`, `pod_uid`, or Kubernetes names,
check which field is blank:

| Missing fields | Likely cause and fix |
| --- | --- |
| `cgroup_path` is empty for pod traffic | `receptord` is reading its own container cgroup namespace instead of the host tree. Check `cgroup_root` in the `receptord started` log line; it should be `/host/sys/fs/cgroup`. If not, fix the `host-cgroup` `hostPath` mount. |
| `cgroup_path` is set, `pod_uid` is empty | The cgroup path is not a pod cgroup (for example a host systemd unit) or does not match the layouts `cgroups.ParsePath` parses (systemd `kubepods-...-pod<uid>.slice` with `cri-containerd-`, `docker-`, or `crio-` scopes, or cgroupfs `/kubepods/[<qos>/]pod<uid>/<id>`). |
| `pod_uid` is set, `namespace`/`pod`/`container` are empty | Pod metadata lookup is disabled or incomplete. Check logs for `no in-cluster Kubernetes config` or `no Kubernetes client: running without pod metadata` (`--kube=none`). If the informer is active, the container ID may not have appeared in pod status yet; `nucleusd` fills the names in on a later window and retains the last non-empty value. |

If `receptord` logs `cgroup inotify watcher unavailable, falling back to
rescan`, cgroup attribution still works via throttled directory rescans on
cache misses, though newly created pods may take slightly longer to resolve.

### Bare cgroup_id workloads in k3d

In k3d, you will see workloads that carry only a `cgroup_id` with empty
metadata and no `resources`. Because a k3d node is a container on the Docker
VM, the kernel sensors also observe sockets belonging to `dockerd`,
`docker-proxy`, temporary `bpftool` containers, and VM host services. Those
cgroups live outside the k3d node's `/sys/fs/cgroup`, so `receptord` caches
each unknown ID as unresolvable for 30 s to avoid rescanning continuously.

This is expected in k3d. Filter those records out when querying:

```
jq '.[] | select(.cgroup_path != "")'
```

On a real Linux node, every workload cgroup lives inside the host cgroup tree.

### `resources` is null or stale

A workload's `resources` field is `null` on its first observed window (which
only establishes the baseline), for node-scope `cgroup_id = 0`, and for any
cgroup whose directory `receptord` could not resolve. For all other workloads,
`resources` shows the delta from the most recent window in which the cgroup had
network activity, and `nucleusd` keeps that last value while the cgroup stays
quiet. See [Telemetry](telemetry.md#resource-deltas).

## Build problems

### ebpf-verify drift

`make ebpf-verify` fails with:

```
ebpf-verify: the Docker-built object differs from internal/bpfobj/receptord.bpf.o; run make ebpf
```

An image build with `--build-arg BPF_VERIFY=1` fails with a matching
`BPF_VERIFY` message.

This means `bpf/` (or `bpf/Cargo.lock`, `bpf/.cargo/config.toml`, or
`bpf/rust-toolchain.toml`) changed without rebuilding the committed objects, or
someone copied an object produced by `make ebpf-dev` or another toolchain.

Rebuild the canonical objects and retest:

```
make ebpf
make test test-priv
```

Stage both updated `internal/bpfobj/*.bpf.o` files alongside your `bpf/`
changes. Never commit objects built by `make ebpf-dev`. We have verified
byte-for-byte identity across builds on an arm64 host; on amd64, the same
arm64 Docker stage runs under QEMU.

### Colima disk full

Builds failing with `no space left on device`, failed k3d image imports, or
disk-pressure pod evictions mean the Docker VM disk is full. It holds the dev
image, BuildKit caches, four persistent Go and Cargo cache volumes, the k3d
node image, and imported images.

Reclaim space starting with the cheapest items to recreate:

```
k3d cluster delete autonoma-e2e                  # if you do not need the test cluster
docker builder prune                             # BuildKit cache, including the BPF toolchain stage
docker image prune
docker volume rm receptord-cargo-target receptord-go-build   # rebuilt on demand
```

Check remaining space with `docker system df` and `colima ssh -- df -h`. To
provision a larger disk, check `colima start --help` for your Colima version's
`--disk` flag.

### `make images` fails to download

`make images` fetches Go modules, the pinned Rust nightly via `rustup`, and the
`bpf-linker` release inside Docker. Verify that containers inside your Docker
VM have working DNS and outbound HTTPS access.

## Test and matrix problems

### Programs linger about 1 s after close

Right after a `receptord` pod terminates or a test closes its BPF collection,
`bpftool prog show` may still display the old programs for roughly one second
because the kernel frees closed BPF programs asynchronously.

Poll instead of asserting immediately. Privileged Go tests poll for up to 5 s,
and the hard-kill cleanup check in `make e2e` polls for up to 10 s.

### Privileged tests see foreign programs

Run `make test-priv` by itself. Its cleanup assertions check kernel-wide that
no `gate_` program remains loaded, so concurrent test binaries, `make e2e`,
`make bench`, or another `receptord` sharing the same Docker VM kernel will
interfere. The Makefile passes `-p 1` to keep Go test packages serialized.

### The matrix VMs

Running `make matrix` requires `limactl` on the host (`limactl: command not
found` means Lima is not installed). Keep the repository checkout under `$HOME`
so Colima can access the binaries written to `.matrix/` (Colima mounts only
`$HOME` into its VM).

Expect the first matrix run to take a long time: the script creates each Lima
VM from `deploy/matrix/<name>.yaml` on first use, and x86_64 VMs run under QEMU
TCG emulation on arm64 hosts (roughly 2 minutes to boot, with a 40-minute start
timeout). The script stops only the VMs it started unless you set
`MATRIX_KEEP_RUNNING=1`, and it never deletes VMs; stop any leftover VM
manually with `limactl stop <name>`.

Arm64 rows below 6.4 fail the BPF trampoline tests by design and are
informational only. Per-binary logs land in `.matrix/logs` and the summary
table is written to `.matrix/results.tsv`.
