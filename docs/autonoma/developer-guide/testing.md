# Testing

Tests are organized into five levels, ordered from fastest local checks to full
cluster runs.

| Level | Command | Needs | What it checks |
| --- | --- | --- | --- |
| Unit (Go) | `make test` | Docker | Pure userspace behavior: flag parsing, manifest args, ABI layouts, program whitelist, TLS/mTLS, health probes, filtering, `inotify` watching, diagnostic socket, batching, store, HTTP API, and transport. |
| Host tests (Rust) | `make test` | Docker | `bpf/receptord-logic`: counter deltas, RTT bounds, address normalization, port zeroing, sockaddr and header parsing, zero-window edges, and listen-overflow checks. |
| Privileged | `make test-priv` | Docker VM kernel with BTF | Real BPF programs load, attach, and record live TCP, UDP, and precursor traffic on the Docker VM's kernel. |
| Kernel matrix | `make matrix` | `limactl`, time | The privileged test suite across Linux 5.15, 6.1, and 6.8. |
| Cluster | `make e2e`, `make bench` | k3d, disposable cluster | End-to-end endpoint discovery, mTLS enforcement, hard-kill cleanup, and zero-impact overhead benchmark. Result slots are currently empty. |

## Unit tests

`make test` runs both test suites inside the dev container:

```
go test -count=1 ./...
cargo test --manifest-path bpf/Cargo.toml -p receptord-logic --target <host triple>
```

Cargo runs from the repository root rather than `bpf/`, so
`bpf/.cargo/config.toml` (the `bpfel-unknown-none` target and `build-std`) is
bypassed and `--target` uses the container's native triple. Because
`receptord-logic` sets `#![cfg_attr(not(test), no_std)]`, its tests in
`bpf/receptord-logic/src/tests.rs` execute as ordinary host unit tests.

Key unit test packages:

- `internal/abi`: `TestLayouts` (struct sizes and offsets),
  `TestGoFieldsMatchBTF` (Go field names and offsets against the Rust BTF in
  the committed objects), `TestCheckWhitelistAcceptsEmbedded` and whitelist
  rejection cases, and `TestCheckMapSizesAcceptsEmbedded`.
- `internal/agent`: `TestProductionProgramSet` (exact 13-program list, 15-char
  name limit, and optional trampoline prefixes), `TestFlowMapEntries`,
  `TestSizeFlowMaps`, directive/filter and self-health tests,
  `TestRunRefusesWithoutTransportSecurity`, `TestDialOptionsMTLS`, and
  `health_test.go` (startup grace, tick stall detection on `/healthz`, and
  `/readyz` transitions).
- `internal/tlsconf`: TLS 1.3 mTLS handshake, rejection of untrusted CAs,
  missing client certs, and mismatched server names, plus live certificate
  rotation without losing the previous valid cert on corrupt rewrites.
- `internal/nucleus`: `creds_test.go` (rate-limited handshake failure logging),
  store folding and limits, HTTP views, and gRPC ingest tests.
- `internal/batch`: batch assembly, 256 KiB splitting, and `filter_test.go`
  (all four namespace and cgroup-prefix include/exclude filter lists).
- `internal/cgroups`: path parsing, resource delta calculation, and
  `watch_linux_test.go` (`inotify` directory creation, moves, overflow resync,
  and shutdown lifecycle).
- `internal/diag`: socket permissions (`0600`), stale socket cleanup, read-only
  HTTP enforcement, and split-batch reassembly across `/v1/health`,
  `/v1/features`, and `/v1/flows`.
- `internal/kernlayout`: synthetic BTF field resolution and `dropreason_test.go`
  (`kfree_skb` reason probing and default denylist filtering).
- `internal/gate`: `TestCoreRelocCountOnEmbedded`, confirming zero CO-RE
  relocations in the committed objects.
- `api/autonoma/v1/contract_test.go`: protobuf field numbers, enum values, and
  the reserved field range 10 to 29 on `NucleusDirective`.
- `cmd/receptord`, `cmd/nucleusd`, and `cmd/receptorctl`: flag parsing,
  defaults, and error exit codes; `TestDeployManifestArgsAreAccepted` (keeping
  base and overlay manifests aligned with CLI flags); `receptorctl` text and
  JSON formatting; and `TestServeEndToEnd` / `TestServeMTLS` loopback streaming
  tests.
- `internal/certrot`: CA creation and persistence, in-memory server certificate
  rotation, and `certificates.k8s.io/v1` CSR signing and client rotation.

## Privileged tests

Files named `*_priv_test.go` carry `//go:build privileged`. They load BPF
programs into the running kernel, skip automatically when not run as root, and
live in `internal/bpfload`, `internal/gate`, `internal/kernlayout`,
`internal/sensors`, `internal/harvest`, and `internal/agent`.

Run them with:

```
make test-priv
```

This executes `go test -count=1 -p 1 -tags privileged ./...` inside a
`--privileged --cgroupns=host` dev container. `--privileged` exposes
`/sys/kernel/btf` and `/sys/fs/cgroup`, while `--cgroupns=host` mounts the host
cgroup hierarchy so cgroup IDs read in-kernel match directory inodes seen by the
tests.

Tests run sequentially (`-p 1`) because cleanup assertions check kernel-wide
that no `gate_` programs remain loaded; concurrent test binaries would observe
each other's programs. For the same reason, do not run `make test-priv` while
`make e2e` or `make bench` is running on the same Docker VM.

On kernel 6.8, the kernel frees a closed BPF program asynchronously, so
programs can linger for about 1 s after close. Cleanup tests poll for up to 5 s
before failing.

Main privileged test suites:

- `internal/sensors/tcp_priv_test.go` (`TestTCPSensors`): `EgressAndIngress`
  (loopback listener and client with exact byte counts), `ConnectRefused`
  (`CONNECT_FAILURE` event with `reason_code == 111`), `DualStackListener`
  (IPv4 client on `[::]:P` keyed as `family = 2` with v4-mapped `remote_ip`),
  and `PreexistingConnection` (pre-load traffic excluded).
- `internal/sensors/udp_priv_test.go` (`TestUDPSensors`): `UnconnectedSendto`,
  `ServerReplyCountsOnEgress`, `IPv6Sendto`, `IPv6Connected`, and
  `V4MappedNotDoubleCounted`.
- `internal/sensors/precursors_priv_test.go`: `TestSyncConnectErrors`,
  `TestTCPSendmsgSnapshot`, `TestZeroWindowEdge`,
  `TestListenOverflowAndRetransmit`, `TestSkbDropSensor`, and
  `TestPrecursorRateLimiting`.
- `internal/agent/agent_priv_test.go`: `TestAgentEndToEndLocal` (`AllSensors`
  and `WithoutFentry`, which injects trampoline attach failures to verify
  fallback to `tp_btf` sensors) and `TestAgentFlowMapBudget`.
- `internal/harvest`: `TestHarvestWindows`, `TestHarvestFlipsEpoch`,
  `TestHarvestDrainsInChunks`, `TestHarvestLateWrite`, and `TestEventReader`.
- `internal/gate` and `internal/kernlayout`: `TestGateFieldReads`,
  `TestGateSetStateOnly`, and `TestResolveRunningKernel`.

## Kernel matrix

```
make matrix
MATRIX_INFO_VMS="debian-12-arm64 ubuntu-2204-arm64" make matrix   # all five kernels
```

`scripts/matrix.sh` cross-compiles privileged test binaries for `gate`,
`bpfload`, `kernlayout`, `sensors`, `harvest`, and `agent` for both amd64 and
arm64 inside the dev container, runs each binary as root one at a time on every
configured kernel, and prints one result row per kernel, architecture, and
test.

| Row | Kernel | How | Role |
| --- | --- | --- | --- |
| `colima` | 6.8 arm64 | Dev container on the Docker VM | required |
| `ubuntu-2204-x86_64` | 5.15 | Lima, `deploy/matrix/ubuntu-2204-x86_64.yaml` | required |
| `debian-12-x86_64` | 6.1 | Lima, `deploy/matrix/debian-12-x86_64.yaml` | required |
| `debian-12-arm64` | 6.1 | Lima | informational, `(info)` |
| `ubuntu-2204-arm64` | 5.15 | Lima | informational, `(info)` |

Any failure on a required row fails the run (exit 1); informational rows never
fail the run. The two arm64 Lima rows are expected to fail trampoline tests
because arm64 kernels below 6.4 cannot attach `fentry` or `fexit`. The script
also records whether `/sys/kernel/btf/vmlinux` is readable and
`/sys/fs/cgroup` is cgroup v2. Lima VMs are created on first use, and any VM
started by the script is stopped at the end (never deleted). Logs land in
`.matrix/logs` and rows in `.matrix/results.tsv`. On Apple Silicon hosts, the
x86_64 VMs boot under QEMU TCG emulation in about 2 minutes. Only top-level
`--- PASS/FAIL/SKIP` lines are tabulated, so skipped subtests do not appear as
separate rows. Recorded results live in
[Kernel compatibility](../reference/kernel-compatibility.md).

## Cluster tests

Both cluster scripts create or reuse the k3d cluster `autonoma-e2e` and pin
every `kubectl` command to `--context k3d-autonoma-e2e`. Neither script has
recorded results in the repository yet (the result tables in
[docs/mvp-e2e-results.md](../../mvp-e2e-results.md) are empty), and the
full-scale 50k RPS benchmark and 15-minute disconnect resilience test remain
outside the current prototype scripts.

`make e2e` (`scripts/e2e-k3d.sh`) builds and imports `receptord:dev` and
`nucleusd:dev`, applies `deploy/k8s`, waits for `StatefulSet/nucleusd`
(`--tls-auto`) and `DaemonSet/receptord` (`--tls-csr`), checks that
`Secret/autonoma-ca` excludes `ca.key`, verifies that `nucleusd` rejects a
client certificate signed by an unrelated CA, and deploys `test/e2e`. It then verifies end-to-end endpoint discovery (SRS AC-2) for the
client pod: EGRESS TCP/443 to `1.1.1.1`, EGRESS TCP/5432 to the refuser Service
with failed connects and a `CONNECT_FAILURE` signal (`reason_code` 111), EGRESS
UDP/53 to cluster DNS with `rx_bytes > 0` and no INGRESS record, and accurate
attribution to the `curl`, `nc`, and `dns` containers. Finally, it checks
hard-kill cleanup (SRS AC-5) by force-deleting the `receptord` pod (or sending
`SIGKILL` inside the node with `E2E_HARD_KILL=1`), confirming with `bpftool`
that old program and map IDs vanish within 10 s and the replacement pod loads
and resumes streaming.

`make bench` (`scripts/bench-k3d.sh`) runs `fortio` against `nginx` with
`receptord` alternating OFF and ON, checking the p99 latency delta against the
1.5 % threshold alongside `receptord` CPU and RSS (SRS AC-4). Because it is a
measurement harness rather than a pass/fail unit test, it exits 0 regardless of
the measured verdicts and fails non-zero only if the harness itself breaks.

Full methodology, environment knobs, and caveats are documented in
[docs/mvp-e2e-results.md](../../mvp-e2e-results.md) and
[Configuration](../reference/configuration.md).

## Adding a test

- Put tests that require root or a live kernel in a `*_priv_test.go` file with
  `//go:build privileged`, skip with
  `t.Skip("needs root to load BPF programs")` when `os.Geteuid() != 0`, and
  close every loaded BPF object before returning.
- In sensor test fixtures, pass `agent.OptionalPrefixes` in
  `bpfload.Options{OptionalPrefixes: ...}` so `tp_btf` tests still pass on
  kernels without trampoline support.
- When adding a new package that contains privileged tests, add it to `pkgs` in
  `scripts/matrix.sh`.
