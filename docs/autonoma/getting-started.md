# Getting started

This walkthrough builds Autonoma, runs the k3d end-to-end test, inspects the
collected telemetry, and tears the cluster down. Every `kubectl` command below
pins `--context k3d-autonoma-e2e` so it targets the test cluster instead of
whatever context is active in your shell. Keep that flag when copying commands.

## Prerequisites

### Host and Docker VM

You need a macOS or Linux host running a Docker daemon inside a Linux VM with
BTF (`/sys/kernel/btf/vmlinux`) and cgroup v2 enabled. The host itself needs no
Go, Rust, or BPF toolchain because the Makefile executes builds and tests
inside Docker. Installing Go 1.26.11 locally is optional and only needed for
editor tooling or running `go run ./cmd/... --help`.

We develop on Colima with an Ubuntu arm64 VM on Linux 6.8; Docker Desktop works
the same way. Check your Docker VM's kernel version before starting:

```
docker info --format '{{.KernelVersion}}'
```

Arm64 kernels older than 6.4 cannot attach BPF `fentry`/`fexit` trampolines.
On those kernels `receptord` skips its optional trampoline groups (including
UDP), so the UDP checks in the end-to-end test fail by design. See
[Kernel compatibility](reference/kernel-compatibility.md) for details.

### Tools and local ports

Have these tools on your `PATH`: `docker`, `k3d` (5.x), `kubectl`, `jq`,
`curl`, `openssl`, and `make`. Running `make bench` also requires `awk`.
`kustomize` is optional because `kubectl apply -k` renders manifests directly.

Keep local TCP ports `18080` and `18081` free while `make e2e` runs. The
script port-forwards `nucleusd`'s HTTP API to `18080` (`E2E_LOCAL_PORT`) and
temporarily forwards its gRPC port to `18081` (`E2E_GRPC_PORT`) during the mTLS
rejection check.

### Network and disk space

The Docker VM needs outbound network access. During a cold build and e2e run,
it pulls k3s, CoreDNS, `busybox:1.36`, and `curlimages/curl:8.11.1`, downloads
Go modules, the Rust nightly toolchain, and `bpf-linker`, and connects to
`1.1.1.1:443` from the e2e client pod.

Expect the Docker VM to use several gigabytes of disk space across the dev
image, the multi-stage `receptord` image build, four persistent cache volumes
(`receptord-go-mod`, `receptord-go-build`, `receptord-cargo-registry`,
`receptord-cargo-target`), and the k3d node and imported images. We have not
measured the exact total. Check free space with `docker system df` and
`colima ssh -- df -h`, and see [Colima disk full](troubleshooting.md#colima-disk-full)
if a build runs out of space.

## Clone

```
git clone <repository-url> projectautonoma
cd projectautonoma
```

## Build

```
make dev-image   # build the dev container (Go, Rust nightly, bpf-linker, bpftool, protoc)
make ebpf        # rebuild the two committed BPF objects (optional; see below)
make test        # run unprivileged Go tests and receptord-logic host unit tests
make images      # build receptord:dev and nucleusd:dev
```

Any target that requires the dev container builds `make dev-image`
automatically if the image is missing.

You only need `make ebpf` after editing files under `bpf/`. The repository
commits prebuilt BPF objects under `internal/bpfobj/`, and `make images`
compiles the production BPF object from `bpf/` inside the `receptord` image
build anyway. A cold `make ebpf` takes about 4 minutes on an arm64 Colima VM
(recorded in [docs/mvp-e2e-results.md](../mvp-e2e-results.md)); on an amd64
host that stage runs under QEMU emulation and takes several times longer.

To run the privileged tests that load BPF programs into the Docker VM's kernel,
run `make test-priv`. See [Testing](developer-guide/testing.md).

## Run the k3d end-to-end test

```
make e2e
```

We have not executed `make e2e` yet against this working tree; the result table
in [docs/mvp-e2e-results.md](../mvp-e2e-results.md) is still empty. When you
run it, `scripts/e2e-k3d.sh` performs the following sequence:

1. Creates the single-node k3d cluster `autonoma-e2e` if it does not already
   exist, without switching your current `kubectl` context.
2. Runs `make images` and imports `receptord:dev` and `nucleusd:dev` into the
   cluster.
3. Applies `deploy/k8s` (the default mTLS deployment), waits for
   `StatefulSet/nucleusd` (`--tls-auto`, persisting its CA in
   `/var/lib/nucleusd` and publishing only `ca.crt` in `Secret/autonoma-ca`)
   and `DaemonSet/receptord` (`--tls-csr`, requesting a per-node client cert
   for `autonoma.dev/receptord-client`) to roll out, and verifies the
   `autonoma-ca` Secret excludes `ca.key`. For plaintext development clusters
   without certificates, `deploy/k8s/overlays/insecure` disables mTLS instead.
4. Verifies that `receptord` streams to `nucleusd` over mTLS and that
   `nucleusd` rejects a client certificate signed by an unrelated CA.
5. Applies `test/e2e` and checks that `nucleusd` attributes the client pod's
   TCP/443, refusing TCP/5432 (including a `CONNECT_FAILURE` signal), and
   UDP/53 traffic to the right containers.
6. Records `receptord`'s loaded BPF programs and maps, kills `receptord`, and
   checks that the old programs and maps disappear within 10 seconds and that
   the replacement pod reloads and resumes streaming.
7. Prints one `PASS` or `FAIL` line per check and deletes the cluster if this
   run created it.

To keep the cluster running after the checks finish so you can inspect the
data, pass `E2E_KEEP=1`:

```
E2E_KEEP=1 make e2e
```

See [Configuration](reference/configuration.md#scripts-e2e-k3dsh) and
[docs/mvp-e2e-results.md](../mvp-e2e-results.md) for the remaining environment
variables (`E2E_SECCOMP`, `E2E_HARD_KILL`, `E2E_OUT_DIR`, and others).

## View the data

With the cluster still running, port-forward `nucleusd`'s HTTP API:

```
kubectl --context k3d-autonoma-e2e -n autonoma-system port-forward svc/nucleusd 8080
```

In a second terminal, query the endpoints:

```
curl -s localhost:8080/healthz
curl -s localhost:8080/v1/nodes | jq
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' | jq
curl -s localhost:8080/metrics | grep '^nucleusd_'
```

To list the outbound endpoints recorded for each container in `e2e-client`:

```
curl -s 'localhost:8080/v1/workloads?namespace=e2e&pod=e2e-client' |
  jq -r '.[] | select(.container != "") | .container as $c | .endpoints[]
         | "\($c)\t\(.direction) \(.protocol) \(.remote_ip):\(.remote_port)\tattempts=\(.connect_attempts) failed=\(.connect_failures)"'
```

You should see `curl` talking to `EGRESS TCP 1.1.1.1:443`, `nc` hitting
`EGRESS TCP <refuser ClusterIP>:5432` with climbing `connect_failures`, and
`dns` querying `EGRESS UDP <kube-dns ClusterIP>:53`. See
[Reading the data](user-guide/reading-the-data.md) and
[Telemetry](telemetry.md) for what each field means.

## Tear down

Delete the k3d cluster when you are finished:

```
k3d cluster delete autonoma-e2e
```

Running `make e2e` without `E2E_KEEP=1` deletes the cluster automatically,
provided that run created it. A cluster that already existed is left running.

To reclaim Docker disk space afterwards, remove the dev images and build cache
volumes you no longer need:

```
docker image rm receptord:dev nucleusd:dev
docker volume rm receptord-go-mod receptord-go-build receptord-cargo-registry receptord-cargo-target
```

## Next steps

- Read [Architecture](developer-guide/architecture.md) to see how the kernel
  sensors, harvester, and control plane fit together.
- Read [Deploying](user-guide/deploying.md) to inspect the Kubernetes manifests
  and mTLS setup.
- Check [Troubleshooting](troubleshooting.md) if a build, rollout, or test
  fails.
