# MVP end-to-end: runbook and results

This runs `receptord` and `nucleusd` in a throwaway k3d cluster, drives a small
workload through it, and checks what `nucleusd` reports against SRS AC-2
(TCP and UDP outbound endpoint discovery) and AC-5 (hard-kill safety).

**Results: not yet run.** The slots at the end are empty. Nothing in this file
is a measurement until you fill them in.

The zero-impact benchmark for SRS AC-4 (`make bench`) has its own section at
the end, [Zero-impact benchmark](#zero-impact-benchmark-srs-ac-4), with its own
results slot.

## Prerequisites

On the host:

- A Docker daemon whose VM kernel is the one you want to test. This runbook
  assumes Colima (Ubuntu VM, kernel 6.8, arm64); Docker Desktop works the same
  way. Run `docker info --format '{{.KernelVersion}}'` to see it.
- `docker`, `k3d` (5.x), `kubectl`, `jq`, `curl` and `make` on `PATH`. The
  script stops at once with a message if `jq` is missing.
- The dev image, because it provides `bpftool`: `make dev-image` once. `make e2e`
  builds it if it is missing.
- Internet access from the VM. The cluster pulls k3s, CoreDNS, `busybox:1.36`
  and `curlimages/curl:8.11.1`; `k3d image import` pulls the k3d tools image;
  the client pod connects to `1.1.1.1:443`.
- Nothing else loading BPF programs on the Docker VM while the script runs.
  AC-5 counts programs and maps by name prefix across the whole kernel, so a
  concurrent `make test-priv` would skew it.
- Local port 18080 free (change it with `E2E_LOCAL_PORT`).

The k3d cluster is `autonoma-e2e`: one server, no agents, traefik and servicelb
disabled. Every `kubectl` call in the script uses the context
`k3d-autonoma-e2e`, and creating the cluster does not switch your current
context.

## Run it

```
make e2e
```

It builds the images (`make images`), imports them into the cluster, applies
the manifests, runs the workload, prints one PASS or FAIL line per check, and
deletes the cluster if this run created it. A cluster `autonoma-e2e` that
already existed is reused and left running afterwards, with what the run
deployed. The exit status is non-zero if any check FAILed. On a failure it
prints the pod list, `describe` output and logs before any cleanup.

The receptord image compiles its BPF object from `bpf/` in a first Docker
stage and embeds that object instead of the committed
`internal/bpfobj/receptord.bpf.o`. That stage is the one build path of the
committed objects too: `make ebpf` builds both of them (without and with the
`gate` feature) through it, and `make ebpf-verify` builds the production
object through it and fails unless it is byte for byte the committed one;
`docker build --build-arg BPF_VERIFY=1` makes the image build fail the same
way. The stage is pinned to `linux/arm64` on every build host, because the
rustup toolchain path and cargo's `-C metadata` hash both contain the host
triple and reach the object's bytes: an arm64 and an amd64 build host
therefore produce the same bytes. On an amd64 host the stage runs under QEMU
user-mode emulation (binfmt_misc, which Docker Desktop has and Linux needs
`docker run --privileged --rm tonistiigi/binfmt --install arm64` for), several
times slower than native. On the arm64 Colima VM a cold `make ebpf` takes
about 4 minutes (the toolchain stage dominates) and about 25 seconds once that
stage is cached; the emulated amd64 time has not been measured, expect
several times that cold. The Docker layer cache keeps a rebuild with
unchanged toolchain fast. `make ebpf-dev` compiles the crate
in the dev container for quick compile feedback; it writes no object and is
not canonical.

To keep the cluster so you can look at the data (the workload pods keep running
and `nucleusd` keeps updating):

```
E2E_KEEP=1 make e2e
k3d cluster delete autonoma-e2e        # when you are done
```

Other knobs, all environment variables:

| Variable | Default | Effect |
| --- | --- | --- |
| `E2E_KEEP` | `0` | `1` keeps the cluster afterwards even if this run created it. A pre-existing cluster is never deleted. |
| `E2E_SECCOMP` | `RuntimeDefault` | `Unconfined` patches the receptord DaemonSet; see [Seccomp fallback](#seccomp-fallback). |
| `E2E_WORKLOAD_WAIT` | `20` | Seconds the workload runs before `nucleusd` is queried. |
| `E2E_ASSERT_TIMEOUT` | `60` | Seconds the AC-2 checks may take to become true. |
| `E2E_LOCAL_PORT` | `18080` | Local port of the `nucleusd` port-forward. |
| `E2E_DEV_IMAGE` | `receptord-dev:latest` | Dev image that provides `bpftool`. |
| `E2E_HARD_KILL` | `0` | `1` kills receptord with a real SIGKILL inside the k3d node instead of force-deleting its pod; see [AC-5 and the SRS](#ac-5-and-the-srs). |
| `E2E_OUT_DIR` | unset | Directory that receives `workloads.json`, `nodes.json` and `metrics.txt`, so the evidence outlives the cluster. |

Running it again is safe. An existing cluster is reused, the images are
re-imported and both workloads are restarted to pick them up, and the `e2e`
namespace is deleted and recreated so an earlier client pod does not linger.

## What is deployed

`deploy/k8s` (namespace `autonoma-system`):

- `nucleusd`: single-instance StatefulSet (1 replica, `1Gi` `ReadWriteOnce`
  PVC at `/var/lib/nucleusd` for SQLite WAL persistence and the CA), non-root
  (65532, `fsGroup: 65532`), read-only root filesystem, all capabilities
  dropped, startup/readiness/liveness probes on `GET /healthz`. Service
  `nucleusd` exposes gRPC on 7443 and HTTP on 8080 (plus headless Service
  `nucleusd-headless`). By default it runs with `--tls-auto`: it persists its
  CA under `/var/lib/nucleusd`, publishes only `ca.crt` into
  `Secret/autonoma-ca`, rotates its in-memory server certificate, and
  approves/signs `certificates.k8s.io/v1` CSRs for
  `autonoma.dev/receptord-client`. Starting without an explicit transport mode
  (`--tls-auto`, static `--tls-ca`/`--tls-cert`/`--tls-key`, or `--insecure`)
  exits with status 2. `scripts/gen-certs.sh` remains available as a
  manual/local utility (and creates `--other-ca` certs for the mTLS rejection
  check).
- `receptord`: a DaemonSet, one pod per node, running as UID 0 with every
  capability dropped except `BPF` and `PERFMON`, `privileged: false`, and a
  read-only root filesystem. It mounts `/sys/kernel/btf` and the host's
  `/sys/fs/cgroup` (at `/host/sys/fs/cgroup`) read-only. By default it runs
  with `--tls-csr` and `--tls-server-name=nucleusd.autonoma-system.svc`,
  generating an in-memory per-node key, requesting and auto-rotating a client
  certificate via `certificates.k8s.io/v1`, and verifying `nucleusd` against
  `Secret/autonoma-ca`, satisfying `FR-4.1`; starting without an explicit
  transport mode exits with status 2. Plaintext gRPC (`--insecure`) is
  available only as an opt-in development overlay
  (`deploy/k8s/overlays/insecure`). It serves plain-HTTP `/healthz` (liveness)
  and `/readyz` (readiness) on `:9090` (`--health-listen=:9090`, container port
  `health`), with a startup probe allowing up to 180 s for PVC bind, CA/CSR
  issuance, pod-cache sync, BPF load, and the first batch: `/readyz` returns
  200 once BPF sensors are loaded and the first batch has been built (503
  before that and on shutdown), and `/healthz` checks that the harvest loop
  completes ticks within `max(3 × flush_interval, 5 s)`. A ClusterRole grants
  `pods` get/list/watch (so `--kube=auto` can name pods and containers) and
  `certificatesigningrequests` create/get/watch; a namespace-scoped Role grants
  get/watch on `Secret/autonoma-ca`.
- receptord's memory limit is 256Mi. The kernel charges the BPF maps to the
  pod's memory cgroup, and the two `LRU_PERCPU` flow maps preallocate
  `2 × entries × 72 B × possible CPUs`: 4,718,592 B (4.5 MiB) per possible
  CPU at the full 32,768 entries. Unscaled, the maps alone would outgrow
  256Mi above 56 possible CPUs (57 × 4.5 MiB = 256.5 MiB), and with the
  96 MiB RSS budget (`NFR-4`) added they would not fit above 35 (36 × 4.5 MiB
  + 96 MiB = 258 MiB). `--flow-map-mem-budget` (default and set in the
  DaemonSet: 134217728, 128 MiB) caps that (SRS `NFR-4`): before loading,
  receptord sizes both maps to `min(32768, ⌊budget / (144 B × possible CPUs)⌋)`
  entries, at least 1,024. Full capacity holds up to 28 possible CPUs; 128
  CPUs get 7,281 entries; the maps stay within 128 MiB up to 910 possible
  CPUs (910 × 144 B × 1,024 = 127.97 MiB, 1,024 entries each). From 911
  possible CPUs the 1,024-entry floor costs more than the budget, receptord
  logs a Warn (`flow map memory budget is below the minimum capacity`) and
  the 256Mi limit is no longer guaranteed. The startup log line
  `receptord started` shows `flow_map_capacity`, `flow_map_mem_budget` and
  `possible_cpus`, and `/v1/nodes` reports the effective capacity as
  `self_health.flow_map_capacity`. With the budget enforced, 256Mi holds up
  to about 900 possible CPUs: 96 MiB RSS budget + 128 MiB flow maps + the
  512 KiB ring buffer + headroom for `SOCK_CTX` (64 B per tracked socket) and
  the maps' per-entry kernel overhead.
- NetworkPolicy `nucleusd-ingress`: adds a network-level layer on top of mTLS
  so only the receptord pods (by the DaemonSet's pod labels, in
  `autonoma-system`) may reach nucleusd's gRPC port 7443; the HTTP API and
  `/metrics` on 8080 stay open, so `kubectl port-forward`, the probes and an
  in-cluster Prometheus work. k3s (and so k3d) ships a NetworkPolicy controller
  that enforces it; some CNIs ignore NetworkPolicies, and there the policy
  silently does nothing.

These manifests are for k3d and the MVP only: although the gRPC ingest on 7443
uses TLS 1.3 mTLS by default (plaintext only via `deploy/k8s/overlays/insecure`),
the read-only HTTP connectivity API and `/metrics` on 8080 are plaintext and
unauthenticated and cover the whole cluster, and the memory limit is a fixed
256Mi. Do not apply them to a shared cluster. Every `kubectl` command in this
document names the context `k3d-autonoma-e2e`, so a copied command cannot reach
another cluster.

`test/e2e` (namespace `e2e`):

- Pod `refuser` runs `sleep`, with Service `refuser` on port 5432. Nothing
  listens there, so connections to the Service are reset.
- Pod `e2e-client` has three containers, so each gets its own cgroup:
  `curl` runs `curl https://1.1.1.1` every 5 s; `nc` runs
  `nc -w 2 refuser.e2e.svc 5432` every 5 s; `dns` runs `nslookup example.com`
  every 5 s. The pods run forever, so they still exist when `nucleusd` is
  queried.

## What each check asserts

The AC-2 checks read `GET /v1/workloads?namespace=e2e&pod=e2e-client` through a
port-forward, keep only the entries whose `pod_uid` is the client pod's UID,
and retry for up to `E2E_ASSERT_TIMEOUT` seconds until all of them hold.

| Check | Passes when |
| --- | --- |
| receptord streams to nucleusd | `/v1/nodes` lists at least one node. |
| e2e workload Ready | Both e2e pods reach Ready and the script can read the client pod's UID, the refuser ClusterIP and the DNS server. If not, the AC-2 checks are reported as one FAIL rather than skipped. |
| AC-2 EGRESS TCP/443 to 1.1.1.1 | An endpoint with `direction` EGRESS, `protocol` TCP, `remote_ip` 1.1.1.1, `remote_port` 443 exists. |
| AC-2 EGRESS TCP/5432 to the refuser ClusterIP | The same for the `refuser` Service ClusterIP and port 5432, with `connect_attempts` and `connect_failures` both at least 1. |
| AC-2 EGRESS UDP/53 to the cluster DNS ClusterIP | The same for UDP, port 53, and the nameserver in the pod's `/etc/resolv.conf` (the `kube-dns` ClusterIP in k3s). |
| AC-2 DNS reply counted in rx_bytes | That UDP/53 endpoint has `rx_bytes` above 0. |
| AC-2 no INGRESS record for the DNS server | The pod has an EGRESS UDP/53 endpoint to the DNS server, and no INGRESS UDP endpoint has the DNS server as `remote_ip`. Missing data never passes. |
| AC-2 attribution | The 443 flow is under container `curl`, the 5432 flow under `nc`, the UDP/53 flow under `dns`. |
| AC-2 CONNECT_FAILURE signal | The pod has a `CONNECT_FAILURE` signal for the refuser ClusterIP and port 5432 with `reason_code` 111 (`ECONNREFUSED`). |
| AC-5 shared kernel | The Docker daemon's kernel and the k3d node's `kernelVersion` are equal. |
| AC-5 programs loaded | `bpftool` finds at least 2 programs (`tcp_set_state` and `tcp_probe`) with the receptord names. 5 are expected on kernel 6.8: the three `udp` programs come with them. |
| AC-5 maps created | `bpftool` finds at least 2 receptord maps. 8 are expected: `FLOW_STATS_0`, `FLOW_STATS_1`, `FLOW_EPOCH`, `SOCK_CTX`, `PRECURSOR_EVENTS`, `PRECURSOR_RATELIMIT`, `DROP_REASON_FILTER` and `RECEPTOR_TELEMETRY`. |
| AC-5 kill | The pod is force-deleted (`kubectl --context k3d-autonoma-e2e -n autonoma-system delete pod --grace-period=0 --force`), or with `E2E_HARD_KILL=1` receptord is SIGKILLed inside the node. The command itself must succeed. |
| AC-5 old programs gone | None of the program IDs seen before the kill is still loaded within 10 s. |
| AC-5 old maps gone | None of the map IDs seen before the kill is still loaded within 10 s. A leaked map would fail here while the programs are gone. |
| AC-5 replacement loaded | Within 90 s the old IDs are still gone, and the program count and the map count are back to what they were. |
| AC-5 replacement streams | After the old receptord is dead (its programs and maps are gone, plus a 1 s settle), the script reads `/v1/nodes` as a baseline. Then both the sum of `batches` and the newest `last_seen` must pass it. Both come from `nucleusd`, so no clock of the host or the VM is involved. The baseline has to be taken after the old process died: it keeps streaming until it is stopped, and `nucleusd` counts batches per node name across reconnects, so a baseline from before the kill would be beaten by the old process alone. |

Details to know when reading AC-5:

- Programs are matched by the name prefixes `tcp_set_state`, `tcp_probe`
  and `udp_` (`udp_sendmsg`, `udp_v6_sendmsg`, `udp_recv`). Maps are matched
  by `FLOW_STATS_`, `FLOW_EPOCH`, `SOCK_CTX`, `PRECURSOR_`, `DROP_REASON_`
  and `RECEPTOR_TELE`. The kernel truncates object names to 15 characters,
  so for example `PRECURSOR_EVENTS` appears as `PRECURSOR_EVENT`, which is
  why the map prefixes stop short.
  `RECEPTOR_CONFIG` is the `.rodata` map and is not matched.
- `bpftool` runs as `docker run --rm --privileged receptord-dev bpftool -j prog show`
  (and `map show`) on the Docker daemon, not inside the cluster. That works
  only because a k3d node is a container on that same daemon, so the daemon's
  VM and the node share one kernel and BPF program and map IDs are global to
  it. The shared-kernel check is there to catch the case where they do not (a
  remote `DOCKER_HOST` that is not the k3d host). The 10 s window includes
  about a second per `bpftool` call.
- Gone means the old IDs are absent, not that the count dropped. The
  replacement may load its objects before the old ones are freed, and the IDs
  keep the two apart.
- A command that cannot be evaluated is a FAIL line, not a crash and not a
  skip: if `bpftool` cannot list the objects, the pod cannot be found, the kill
  command fails, or the workload does not come up, the summary still prints.

### AC-5 and the SRS

SRS AC-5 says `kill -9` on receptord under active traffic leaves no orphaned
BPF programs and no orphaned maps. The default kill here is a force delete:
`--grace-period=0 --force` removes the pod object at once and has the kubelet
stop the container. That exercises the kubelet's stop path (the runtime's
signal and then SIGKILL), so it is a subset of the SRS wording: it shows the
programs and maps are freed when the process dies, but the signal does not
come from `kill -9` and the DaemonSet creates a new pod.

`E2E_HARD_KILL=1` closes that gap:

```
E2E_HARD_KILL=1 make e2e
```

The script then runs, inside the k3d node,

```
docker exec k3d-autonoma-e2e-server-0 sh -c 'for d in /proc/[0-9]*; do ...; kill -9 <pid> when /proc/<pid>/comm is receptord; done'
```

It does not use `pkill`, because the node image's tools are not guaranteed;
the loop needs only `sh`. The name to match holds because the container runs
`/receptord`, the kernel sets a process's `comm` from the executable's file
name, and the pods' processes are descendants of the node container's PID
namespace, so the node's `/proc` lists them. The kubelet then restarts the
container in the same pod (restart count goes up), instead of creating a new
pod, and the same gone and replacement checks run. If the kill reports no
process, it is a FAIL line.

Not covered by either mode: killing under active traffic with a measured count
of dropped application requests, and the 15-minute `nucleusd` blackhole in the
first bullet of SRS AC-5.

The 5 s client loop and the 90 s bound on the replacement are choices of this
runbook, not of the SRS. The pods are given time to pull images (up to 240 s).

## View the data

With `E2E_KEEP=1`, or any time the cluster is up:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system port-forward svc/nucleusd 8080
```

In another terminal:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' | jq
curl -s localhost:8080/v1/nodes | jq
curl -s localhost:8080/metrics | grep '^nucleusd_'
curl -s localhost:8080/healthz
```

### What to look at

The idea is that `nucleusd` knows, per pod and container, where each workload
connects, how often connecting fails, and what the cgroup was doing at the time,
without anything running inside the pods.

**The outbound endpoint list per container.** Each workload entry is one
cgroup. `container` says which one, and `endpoints` lists everything it talked
to:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' |
  jq -r '.[] | select(.container != "") | .container as $c | (.endpoints // [])[]
         | "\($c)\t\(.direction) \(.protocol) \(.remote_ip):\(.remote_port)\tattempts=\(.connect_attempts) failed=\(.connect_failures) tx=\(.tx_bytes) rx=\(.rx_bytes)"'
```

Expect `curl` to show `EGRESS TCP 1.1.1.1:443`, `nc` to show
`EGRESS TCP <refuser ClusterIP>:5432`, and `dns` to show
`EGRESS UDP <kube-dns ClusterIP>:53`. The peer is the Service ClusterIP, not the
backing pod: the socket connects to the ClusterIP and the translation to the
pod happens later in netfilter. The `nc` container also does a DNS lookup of
`refuser.e2e.svc`, so it has a UDP/53 endpoint too.

**Failed connects.** The `nc` container's 5432 endpoint should have
`connect_failures` climbing by about one every 5 s and `connect_successes` at 0.
The same failure is also in `signals`:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' |
  jq '.[] | select((.signals // []) | length > 0) | {container, signals}'
```

Look for `"kind": "CONNECT_FAILURE"` with `"reason_code": 111`.

**Resource deltas.** `resources` comes from the latest batch that included
the cgroup. Its `cpu_*_delta_usec`, `psi_*_delta_usec` and
`memory_*_events_delta` are the delta over the last window only (from the end
of the window before it to the end of that window), even when the cgroup had
no traffic in the windows before: receptord samples every cgroup it tracks
every window. `memory_current_bytes` and `memory_peak_bytes` are
instantaneous, at the end of that window. `resources` is `null` on the first
sighting of a cgroup (receptord has no baseline yet) and stays `null` until a
later batch carries one; a cgroup receptord has not seen for 120 windows
starts over.

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' |
  jq '.[] | select(.resources != null) | {container, resources}'
```

**Everything else on the node.** Drop the `pod` filter to see every workload,
including the k3s system pods. Entries for a cgroup that is not a pod (systemd
units, the node itself) have empty pod fields and a `cgroup_path` or
`systemd_unit` instead:

```
curl -s localhost:8080/v1/workloads | jq -r '.[] | "\(.namespace)/\(.pod)/\(.container)\t\(.cgroup_path)"'
```

Some entries have only a `cgroup_id`, with every metadata field empty. In
k3d that is expected: the node is a container on the Docker VM and receptord
sees the VM's whole kernel, so sockets of processes outside the node
container (dockerd, docker-proxy, the `bpftool` containers the script runs,
the VM's own services) are counted, but their cgroups are not in the node's
`/sys/fs/cgroup` that receptord resolves against. receptord caches such an
unresolvable id for 30 s, so they do not make it rescan the cgroup tree every
second.

**The agent's own health.** `/v1/nodes` shows what each receptord loaded and
whether it is keeping up:

```
curl -s localhost:8080/v1/nodes |
  jq '.[] | {node, receptord_version, kernel_release, batches,
             features: .self_health.active_features,
             ringbuf_events_dropped: .self_health.ringbuf_events_dropped,
             grpc_batches_dropped: .self_health.grpc_batches_dropped,
             tracked_cgroups: .self_health.tracked_cgroups}'
```

`ringbuf_events_dropped` and `grpc_batches_dropped` should be 0 in this run.

To look at the BPF programs yourself, on the Docker VM's kernel:

```
docker run --rm --privileged receptord-dev bpftool prog show | grep -E 'tcp_set_state|tcp_probe|udp'
```

## Seccomp fallback

The receptord container sets `seccompProfile: RuntimeDefault`. containerd's
default profile should allow `bpf(2)` for a container holding `CAP_BPF`, but
this has not been tried on k3s. If it does not, the receptord pod crash-loops
(`kubectl --context k3d-autonoma-e2e -n autonoma-system rollout status ds/receptord` times out, and the script prints
`receptord did not roll out`) and its log shows `operation not permitted` or
`EPERM` at the first `bpf()` call, while the same binary works as a privileged
container.

Confirm it is seccomp and not a missing capability by running the one thing that
changes:

```
E2E_SECCOMP=Unconfined make e2e
```

That patches the DaemonSet's `seccompProfile.type` to `Unconfined` after
applying the manifests. If it passes, make the change permanent in
`deploy/k8s/base/receptord.yaml` (set `type: Unconfined`, and update the comment
above it to say why), and record it in the results below. To try it by hand on
a kept cluster:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system patch ds receptord --type=json \
  -p '[{"op":"replace","path":"/spec/template/spec/containers/0/securityContext/seccompProfile/type","value":"Unconfined"}]'
```

If it still fails with `Unconfined`, the cause is a capability. Read which
syscall in the log and compare with `CAP_BPF` and `CAP_PERFMON`; do not widen to
`privileged: true` without recording why.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `jq is required ...` | Install `jq`. |
| `dev image receptord-dev:latest not found` | Run `make dev-image`. |
| `nucleusd is not reachable on 127.0.0.1:18080` | The port is in use; set `E2E_LOCAL_PORT`. |
| `nucleusd` or `receptord` stalls waiting for TLS / CA | Check `kubectl --context k3d-autonoma-e2e -n autonoma-system get statefulset,pvc,secret autonoma-ca`, `logs statefulset/nucleusd`, and `kubectl --context k3d-autonoma-e2e get csr` (or deploy `deploy/k8s/overlays/insecure` for dev-only plaintext). |
| Client pod stays `ContainerCreating` or `ImagePullBackOff` | The VM cannot reach Docker Hub. |
| AC-2 TCP/443 fails, the others pass | The VM has no route to `1.1.1.1`, or filters it. |
| The UDP/53 checks FAIL and the TCP ones pass | The kernel has no fentry (arm64 below 6.4). receptord logs the dropped `udp_` group and omits UDP data, so those checks FAIL by design on such a kernel. |
| AC-5 shared kernel FAILs | `DOCKER_HOST` points somewhere other than the host running k3d. |
| AC-5 programs loaded finds fewer than expected | Check `kubectl --context k3d-autonoma-e2e -n autonoma-system logs ds/receptord` for the dropped optional groups. |
| AC-5 maps created finds none | The map names no longer match the prefixes in `scripts/e2e-k3d.sh` (`MAP_RE`); compare with `bpftool map show` on the VM. |
| `E2E_HARD_KILL=1` and the kill FAILs | No process named `receptord` in the node's `/proc`. Check `docker exec k3d-autonoma-e2e-server-0 sh -c 'cat /proc/[0-9]*/comm' \| sort \| uniq -c`. |

## Results

Not yet run. Fill in after a run.

### Environment

| | |
| --- | --- |
| Date | |
| Commit (`git rev-parse --short HEAD`, and `git status` clean or not) | |
| Host and Docker VM (Colima or Docker Desktop) | |
| VM kernel (`docker info --format '{{.KernelVersion}}'`) | |
| k3d, k3s, kubectl versions | |
| Seccomp profile used (`RuntimeDefault` or `Unconfined`) | |
| `E2E_*` overrides | |

### Checks

| Check | PASS or FAIL | Notes |
| --- | --- | --- |
| receptord streams to nucleusd | | |
| e2e workload Ready | | |
| AC-2 EGRESS TCP/443 to 1.1.1.1 | | |
| AC-2 EGRESS TCP/5432 to the refuser ClusterIP, failed connects | | |
| AC-2 EGRESS UDP/53 to the cluster DNS ClusterIP | | |
| AC-2 DNS reply counted in rx_bytes | | |
| AC-2 no INGRESS record for the DNS server | | |
| AC-2 attribution to curl, nc and dns | | |
| AC-2 CONNECT_FAILURE signal, reason_code 111 | | |
| AC-5 shared kernel | | |
| AC-5 programs loaded (count: ) | | |
| AC-5 maps created (count: ) | | |
| AC-5 kill (force delete, or `E2E_HARD_KILL=1` SIGKILL) | | |
| AC-5 old programs gone within 10 s (seconds: ) | | |
| AC-5 old maps gone within 10 s | | |
| AC-5 replacement loaded (programs and maps back to: ) | | |
| AC-5 replacement streams | | |

### Seccomp

Did `RuntimeDefault` allow `bpf()`? If not, the exact log line, and whether
`Unconfined` fixed it:

### Observed data

`/v1/workloads?namespace=e2e&pod=e2e-client` (trimmed):

```
```

`/v1/nodes`:

```
```

Resource deltas seen for the three client containers:

```
```

### Problems and follow-ups


## Zero-impact benchmark (SRS AC-4)

`make bench` compares the latency of a small HTTP service on the k3d node with
`receptord` gone (OFF) and with it loaded and streaming (ON), and measures what
`receptord` itself uses while it runs. It is a measurement: the script exits 0
whatever the verdicts say, and non-zero only when the harness broke.

**Results: not yet run.** Nothing in this section is a measurement until you
fill in [the slot below](#benchmark-results).

### Run it

```
E2E_KEEP=1 make e2e      # optional: deploys receptord and nucleusd and keeps the cluster
make bench
```

`make bench` reuses the cluster `autonoma-e2e` if it exists, and an existing
deployment of `receptord` and `nucleusd` is measured as it is (to benchmark a
rebuilt image, run `E2E_KEEP=1 make e2e` first, which re-imports and restarts
them). If the cluster is absent the script creates it, runs `make images`,
imports the images and applies `deploy/k8s`, the same steps as `make e2e`. It
takes about 15 to 20 minutes with the defaults. The host needs `docker`, `k3d`,
`kubectl`, `jq`, `awk` and `make`; the dev image (`make dev-image`, built by
`make bench` if missing) is used for `bpftool` only.

Knobs, all environment variables:

| Variable | Default | Effect |
| --- | --- | --- |
| `BENCH_QPS` | `5000` | Requested queries per second, all connections together. Lower it if the runs show errors or an actual QPS well below this. |
| `BENCH_DURATION` | `60` | Seconds per run. |
| `BENCH_RUNS` | `3` | Measured runs per arm, alternating OFF, ON, OFF, ON, and so on. |
| `BENCH_WARMUP` | `1` | `1` runs one extra OFF run first and discards it; `0` skips it. |
| `BENCH_SETTLE` | `15` | Seconds to wait after each OFF or ON switch before load starts. |
| `BENCH_RESOLUTION` | `0.00001` | fortio's `-r`, the resolution of its latency histogram, in seconds; see [p99 resolution](#p99-resolution). |
| `BENCH_OUT_DIR` | `.bench` | Where results go, in a directory per run. A relative path is relative to where you run the script. The script puts a `.gitignore` of `*` in it. |
| `BENCH_KEEP` | `0` | `1` keeps what the script created. By default it deletes the cluster if it created it, and otherwise deletes only the `bench` namespace. `receptord` is put back ON either way. |
| `BENCH_DEV_IMAGE` | `receptord-dev:latest` | Dev image that provides `bpftool`. |
| `BENCH_FORTIO_ARGS` | unset | Extra `fortio load` flags, for example `-keepalive=false` to open a connection per request. |

For example: `BENCH_QPS=2000 BENCH_RUNS=5 make bench`. The 16 connections and the
5 s sampling interval are fixed.

### Method

1. `test/bench` (namespace `bench`) holds an nginx Deployment with a Service,
   and a long-lived `fortio` pod (`fortio/fortio:1.77.0`, running `fortio server`
   only to stay alive). nginx is `nginx:1.27-alpine` with its access log off, a
   CPU request of 500m and limit of 1, and a memory limit of 128Mi. fortio has
   a CPU request of 500m and no CPU limit, so the load generator is never
   throttled. Both tags were checked with `docker manifest inspect`.
2. Each run is
   `kubectl --context k3d-autonoma-e2e -n bench exec fortio -- fortio load -qps <Q> -c 16 -t 60s -r 0.00001 -json - http://nginx.bench.svc/`.
   The `-r` is explained under [p99 resolution](#p99-resolution); the rest is
   the command of the brief.
3. OFF patches the `receptord` DaemonSet with the `nodeSelector`
   `autonoma.dev/bench-off: "true"`, which no node has. The DaemonSet controller
   removes the pod; the script waits for it to go and, when the Docker VM's
   kernel is the node's and the dev image exists, confirms with the same
   `bpftool` program filter as `scripts/e2e-k3d.sh` that no receptord program is
   loaded. ON removes the patch, waits for the rollout, confirms the programs
   are loaded and that `nucleusd` counts new batches, then both switches wait
   `BENCH_SETTLE` seconds.
4. One warm-up run (OFF) is discarded. Then the runs alternate OFF, ON, OFF, ON,
   OFF, ON.
5. Every 5 s of every run the script runs the same two probes in both arms: a
   `docker exec` into the k3d node and a read of `nucleusd`'s `/v1/nodes`
   through the API server's service proxy. In an ON run they record
   `receptord`'s container cgroup `cpu.stat` `usage_usec`, `memory.stat` `anon`
   and `memory.current`, read inside the node together with the node's
   `/proc/uptime`, and the `active_flow_entries` `nucleusd` last got from
   `receptord`. In an OFF run the answers are dropped. Running the probes in
   both arms keeps them from being the difference between ON and OFF. Every
   probe has a 5 s limit (`kubectl --context k3d-autonoma-e2e --request-timeout=5s`, and `timeout`,
   `gtimeout` or a background-and-kill fallback around `docker exec`), so a hung
   API server or Docker daemon costs a missing sample, not a stuck benchmark.
6. CPU % of one core is the change in `usage_usec` over the change in uptime,
   per run (first sample to last) and for the highest single 5 s interval. RSS
   is the peak `anon`. The cgroup is found per ON run from the pod UID and
   container ID (k3s uses the cgroupfs driver: `kubepods/[<qos>/]pod<uid>/<containerID>`;
   a systemd-style path with underscores in the UID is also matched).
7. A run is INVALID, and left out of every figure, when:
   - its error rate is above 0.1 %. Errors are the requests whose status is not
     200, which includes socket errors (status `-1`); or
   - it is an ON run and, at its end, `receptord`'s pod UID or container ID is
     not the one it started with, or its restart count changed. A replaced pod
     (eviction, churn) starts again at restart count 0, which is why the UID
     and the container ID are compared and not the count alone; or
   - it is an ON run and fewer than 60 % of the expected samples (one per 5 s,
     so `BENCH_DURATION / 5`, and at least 2) could be read, so `receptord`
     was partly unobserved.

   The reason is in the status column of the report.

The cgroup lookup and the first sample are checked once, before any load runs,
so a wrong path fails in seconds.

### p99 resolution

fortio does not keep every latency. It counts them in a histogram whose bucket
boundaries are multiples of the resolution `-r` (default 0.001 s, 1 ms), with
steps of 1 resolution unit up to 11 units and coarser steps above, and it
reports a percentile by interpolating linearly inside the bucket the percentile
falls in. On this path, where requests take roughly 0.4 to 2 ms, a 1 ms
resolution puts nearly every request in the first few buckets, each as wide as
the latency itself, so p99 would be a function of bucket occupancy: a 1.5 %
change (15 to 30 microseconds) is far below it. The script therefore runs
fortio with `-r 0.00001` (10 microseconds, `BENCH_RESOLUTION`), after which
the buckets around p99 are a small fraction of its value (fortio's own advice is
a tenth of the typical latency). It is recorded in `env.txt` and the report.

This improves p99; it does not make it exact. p99 is still an interpolation
inside a bucket that is still of the order of 10 % of its value wide (the steps
are 1, 2, 5 and 10 resolution units), so the OFF-vs-OFF
spread below includes that quantisation, and `DurationHistogram.Max` and the
request counts are the only exact figures. Put `-r` in `BENCH_FORTIO_ARGS` to
override it (the later flag wins).

### Thresholds

| Quantity | Threshold | Source | Judged as |
| --- | --- | --- | --- |
| p99 latency delta, ON vs OFF | below 1.5 % | AC-4 | mean of the valid ON runs against mean of the valid OFF runs |
| `receptord` CPU | below 2 % of one core | AC-4, NFR-4 | the worst run mean over the valid ON runs |
| `receptord` RSS | below 96 MiB | AC-4, NFR-4 | the peak `memory.stat` `anon` over the valid ON runs |

The p99 verdict:

| Condition | Verdict |
| --- | --- |
| fewer than 2 valid OFF runs, or no valid ON run | INCONCLUSIVE (no noise floor) |
| the OFF p99 mean is 0 | INCONCLUSIVE (a relative delta is undefined; fortio reported no latency) |
| delta below 1.5 % | PASS, with a NOTE that the PASS is weak when the noise floor is above 1.5 %, and a NOTE when the delta is negative |
| delta not below 1.5 %, noise floor above 1.5 % | INCONCLUSIVE |
| delta not below 1.5 %, noise floor at most 1.5 % | FAIL |

A negative delta (ON faster than OFF) is a PASS, and the script says that a
sensor cannot make the service faster, so it is noise or drift and not a gain.

CPU and RSS are PASS or FAIL against their limits, or INCONCLUSIVE when no valid
ON run has a sample. The script also prints `INFO` for the peak
`active_flow_entries` and a `WARNING` when the actual QPS of a valid run fell
below 95 % of the request.

### Reading the noise floor

The OFF runs are the same configuration repeated. Their p99 should be equal, and
the amount it differs, `(max - min of OFF p99) / OFF mean`, is how much p99
moves between identical runs on this machine at this moment. That is the
noise floor.

- If the delta is smaller than the noise floor, the ON result is inside what
  identical runs already do. A PASS then says only that nothing worse than noise
  was seen, and the script says so. Rerun with a quieter machine, a lower
  `BENCH_QPS` or more runs (`BENCH_RUNS=5`) before reading anything into it.
- If the noise floor is well below 1.5 % and the delta is above it, the
  difference is probably real: FAIL.
- With three runs per arm the spread and the standard deviation (the sample
  standard deviation, n - 1) are rough guides, not estimates you can lean on.
  The ON-vs-ON spread is printed for comparison.

### Output

The report is printed to stdout and saved with the raw data in
`${BENCH_OUT_DIR:-.bench}/<UTC timestamp>/`:

| File | What |
| --- | --- |
| `results.md` | The report: environment, one row per run (requested and actual QPS, errors, p50, p90, p99, max in ms), mean +/- standard deviation of p99 per arm, the p99 delta, the OFF-vs-OFF spread, `receptord`'s CPU, RSS and peak `active_flow_entries` per ON run, and the verdict lines. |
| `runs.tsv` | One row per run, tab-separated, the input of the report. |
| `env.txt` | Date, commit, load settings including the histogram resolution, versions, Docker VM size and kernel, whether OFF and ON were verified with `bpftool`. |
| `fortio-<n>-<arm>.json`, `.err` | fortio's stdout (the JSON) and stderr for each run. |
| `samples-<n>-<arm>.txt` | The cgroup samples of each ON run: uptime, `usage_usec`, `anon`, `memory.current`, `active_flow_entries`. |

`scripts/bench-k3d.sh --report .bench/<stamp>/runs.tsv` prints the report again
from `runs.tsv`, and `--parse-fortio <file>` prints the row parsed from one
fortio output; neither needs a cluster. They are how the parsing and statistics
were checked without one: against a hand-written fortio JSON and hand-written
`runs.tsv` files, including an INVALID run, a restarted `receptord` and an
all-INVALID set.

The fortio JSON fields used are `ActualQPS`, `RetCodes` (status to count, `"200"`
is success, `"-1"` a socket error), `DurationHistogram.Max` and
`DurationHistogram.Percentiles[]` (`Percentile` 50, 90 and 99, `Value`). They are
in seconds; the script prints milliseconds. These names come from fortio's Go
structs at v1.77.0 (they have no `json` tags) and its default `-p` list
(`50,75,90,99,99.9`); no real fortio output has been parsed yet. If the script
stops with `printed no usable JSON` or `a latency field is missing`, open
`fortio-<n>-<arm>.json` and compare.

### Limits: what this does not show

- **A laptop.** The Docker VM shares CPUs, memory and thermal headroom with the
  host, and the load generator, nginx, `receptord`, the kubelet and the API
  server all run on the VM's few vCPUs. Close other work, keep it on power, and
  expect run-to-run swings of several percent in p99; the noise floor is
  there to show how many.
- **k3d networking.** Traffic goes pod to Service ClusterIP to pod through
  kube-proxy's NAT on one node inside a container inside a VM, over veth pairs.
  There is no NIC, so no NIC interrupts, GRO or a second host. The latency
  floor and its variance are those of that path.
- **The load is lower than the SRS's.** AC-4 is stated at 50,000 RPS with `wrk2`
  or `iperf3`; the default here is 5,000 req/s over 16 keep-alive connections.
  A PASS at this load does not establish AC-4 at 50,000 RPS. nginx closes a
  keep-alive connection after 1,000 requests, so at the default rate there are
  only a handful of new connections per second and few live flows. Use
  `BENCH_FORTIO_ARGS=-keepalive=false` for connection churn.
- **`--qps` saturation.** `-qps` is a target, not a guarantee. When the
  generator, nginx or the VM cannot keep up, the actual QPS falls below the
  request and every request queues, so p99 measures the queue and not the
  sensor. The report shows the actual QPS of each run and warns below 95 %;
  lower `BENCH_QPS` until it holds, and record the value used. Runs above 0.1 %
  errors are excluded.
- **CPU is receptord's userspace only.** `cpu.stat` of `receptord`'s cgroup
  counts the Go process. The time the BPF programs take runs in the kernel on
  whichever task hit the hook (nginx, fortio, softirq), so the p99 delta is the
  only place that cost shows up. `memory.stat` `anon` is the RSS the SRS budget
  speaks of; the BPF map memory charged to the cgroup is in `memory.current`,
  shown for context and not judged.
- **No drop storm.** The second sentence of AC-4, a concurrent drop storm of
  1M netfilter drops per second with `precursor_events_ratelimited` rising, is
  not run.
- **Order and drift.** The runs alternate, but the pairs are OFF then ON, so a
  slow drift (thermal throttling, host load) is not cancelled, only sized by the
  OFF-vs-OFF spread. Each ON run starts with a freshly started `receptord`, 15 s
  after it is ready by default.
- **One node, one replica, three runs.** The statistics are those of three
  samples per arm.
- **Interrupting it.** Ctrl-C (or SIGTERM) makes the script put `receptord`
  back ON before it exits, and it ignores further Ctrl-C while it does (up to
  about 2 minutes). SIGKILL cannot be caught: the script prints, when it
  switches `receptord` OFF, the command that restores it:
  `kubectl --context k3d-autonoma-e2e -n autonoma-system patch ds receptord --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":null}}}}'`.
  An in-flight `fortio` keeps running in its pod until its `-t` ends.
- **Other workloads on the node.** The `e2e` namespace's client pod makes a
  connection every 5 s; the script warns if the namespace exists.

### Benchmark troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `could not find or read receptord's container cgroup` | The node is not on cgroup v2, or the pod cgroup is not under `/sys/fs/cgroup`. The script lists the first levels; compare with `docker exec k3d-autonoma-e2e-server-0 sh -c 'ls -d /sys/fs/cgroup/*/*/'`. |
| `receptord's BPF programs are still loaded ... so this is not OFF` | Another `receptord` or a privileged test is loading programs on the Docker VM, or the programs have not been freed yet. |
| `the new receptord is not streaming to nucleusd` | The new pod is Ready but sends no batches; look at `kubectl --context k3d-autonoma-e2e -n autonoma-system logs ds/receptord`. |
| Every run INVALID | The load is too high for the machine: lower `BENCH_QPS`. |
| `fortio run ... failed` | nginx is not reachable as `nginx.bench.svc` from the fortio pod; the script prints fortio's stderr. |
| Warnings about `/v1/nodes` | The API server service proxy to `nucleusd` is not usable; flows and the streaming check are skipped. |

### Benchmark results

Not yet run. Fill in after a run (paste `results.md`).

| | |
| --- | --- |
| Date | |
| Commit and `git status` clean or not | |
| Host, Docker VM CPUs and memory, VM kernel | |
| `BENCH_*` overrides | |
| Seccomp profile of `receptord` | |
| OFF and ON verified with `bpftool` (yes or no) | |

```
```

| Threshold | Verdict | Measured |
| --- | --- | --- |
| p99 delta below 1.5 % | | |
| OFF-vs-OFF noise floor | | |
| `receptord` CPU below 2 % of one core | | |
| `receptord` peak RSS below 96 MiB | | |
| peak `active_flow_entries` | | |

Is the delta within the noise floor? Anything INVALID, any warning, any
deviation from the method above:
