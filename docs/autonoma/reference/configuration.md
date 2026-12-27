# Configuration

This reference documents every flag, environment variable, build argument, script knob, and internal constant defined in `cmd/receptord/main.go`, `cmd/nucleusd/main.go`, `cmd/receptorctl/main.go`, the `Makefile`, the Dockerfiles, and `scripts/*.sh`. All three Go binaries use the standard `flag` package, so `-flag` and `--flag` are equivalent and both `--flag=value` and `--flag value` work.

## receptord flags

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--nucleus` | string | none, required | `nucleusd` gRPC address (`host:port`). |
| `--node-name` | string | `$NODE_NAME`, else the hostname | Node name stamped on every batch and used to scope the pod informer (`spec.nodeName`). |
| `--cgroup-root` | string | `/host/sys/fs/cgroup` if that directory exists, else `/sys/fs/cgroup` | cgroup v2 mount point used to resolve cgroup IDs and read CPU, memory, and PSI files. |
| `--flush-interval` | duration | `500ms` | Initial harvest interval, clamped to `100ms..10s` (`0` means `500ms`). Replaced by the first settings directive from `nucleusd`; see [Flush interval](#flush-interval). |
| `--tls-ca` | string | empty | PEM file with the CA that signs the `nucleusd` server certificate (optional CA override with `--tls-csr`). |
| `--tls-cert` | string | empty | PEM file with the `receptord` client certificate chain. |
| `--tls-key` | string | empty | PEM file with the private key matching `--tls-cert`. |
| `--tls-server-name` | string | `nucleusd.autonoma-system.svc` | Server name `nucleusd`'s certificate must carry when using mTLS. Must not be empty in mTLS mode. |
| `--tls-csr` | bool | `false` | Kubelet-style CSR auto-rotation via Kubernetes `certificates.k8s.io/v1` (in-memory per-node key, rotates at 70% to 80% lifetime). Requires `--kube=auto`. |
| `--tls-signer-name` | string | `autonoma.dev/receptord-client` | `certificates.k8s.io/v1` `signerName` requested with `--tls-csr`. |
| `--tls-namespace` | string | `autonoma-system` | Namespace holding `--tls-ca-secret` when `--tls-csr` is enabled. |
| `--tls-ca-secret` | string | `autonoma-ca` | Secret name holding `ca.crt` when `--tls-csr` is enabled. |
| `--tls-leaf-ttl` | duration | `24h` | Desired client certificate lifetime with `--tls-csr` (must be > 0). |
| `--insecure` | bool | `false` | Stream plaintext gRPC without authentication (development only; cannot be combined with `--tls-*`). |
| `--flow-map-mem-budget` | uint (bytes) | `134217728` (128 MiB) | Combined memory budget of both epoch flow maps. Sizes each map to `min(32768, budget / (144 B × possible CPUs))` entries, floored at 1024. Must be positive. |
| `--health-listen` | string | `:9090` | Listen address for plain-HTTP `/healthz` (liveness) and `/readyz` (readiness) endpoints. Empty disables them. |
| `--diag-socket` | string | empty (disabled) | Optional local read-only Unix domain socket path for `receptorctl` (for example `/run/autonoma/receptord.sock`). |
| `--ratelimit-rate` | uint | `2000` | Per-CPU precursor event refill rate per second. |
| `--ratelimit-burst` | uint | `256` | Per-CPU precursor token-bucket burst size. |
| `--kube` | string | `auto` | Pod metadata source: `auto` uses in-cluster Kubernetes config when present and runs without pod metadata otherwise; `none` disables Kubernetes metadata. |

`receptord` requires exactly one transport mode: `--tls-csr` (optionally with `--tls-ca`) for kubelet-style CSR auto-rotation, all three static `--tls-*` flags (`--tls-ca`, `--tls-cert`, `--tls-key`) for file-based mTLS 1.3, or `--insecure` for plaintext. In static-file mode, `receptord` reads the CA file once at startup and checks `--tls-cert` and `--tls-key` at most every 30 s, reloading them automatically when their modification time or size changes (a failed reload keeps the previous pair and logs `tls key pair reload failed, keeping the previous certificate`).

Help output (the `--node-name` default shows the local hostname, shown here as `<hostname>`):

```
Usage of receptord:
  -cgroup-root string
    	cgroup v2 mount point (default "/sys/fs/cgroup")
  -diag-socket string
    	optional local read-only Unix domain socket path for receptorctl (e.g. /run/autonoma/receptord.sock); empty disables it
  -flow-map-mem-budget uint
    	memory budget in bytes of the two flow maps together; sizes them to min(32768, budget / (144 B × possible CPUs)) entries, at least 1024 (default 134217728)
  -flush-interval duration
    	harvest interval, clamped to 100ms..10s (default 500ms)
  -health-listen string
    	address of the plain-HTTP /healthz (liveness) and /readyz (readiness) endpoints; empty disables them (default ":9090")
  -insecure
    	stream plaintext gRPC without authentication (development only; excludes --tls-*)
  -kube string
    	pod metadata source: "auto" (in-cluster config if present) or "none" (default "auto")
  -node-name string
    	node name stamped on batches (default $NODE_NAME, else the hostname) (default "<hostname>")
  -nucleus string
    	nucleusd gRPC address, host:port (required)
  -ratelimit-burst uint
    	per-CPU precursor token-bucket burst size (FR-2.5) (default 256)
  -ratelimit-rate uint
    	per-CPU precursor event refill rate per second (FR-2.5) (default 2000)
  -tls-ca string
    	PEM file with the CA that signs the nucleusd server certificate
  -tls-cert string
    	PEM file with the receptord client certificate chain
  -tls-key string
    	PEM file with the private key of --tls-cert
  -tls-server-name string
    	name the nucleusd certificate must carry (default "nucleusd.autonoma-system.svc")
```

Flag validation errors are printed as `receptord: <error>` with exit status 2:

| Condition | Error |
| --- | --- |
| positional argument | `unexpected argument "<arg>"` |
| missing `--nucleus` | `--nucleus is required` |
| neither TLS flags nor `--insecure` | `no transport security configured: set --tls-ca, --tls-cert and --tls-key, or --insecure for plaintext gRPC` |
| `--insecure` combined with any `--tls-*` flag | `--insecure cannot be combined with --tls-ca, --tls-cert or --tls-key` |
| partial TLS flags | `incomplete TLS configuration: missing <flags> (--tls-ca, --tls-cert and --tls-key are all required)` |
| empty `--tls-server-name` in mTLS mode | `--tls-server-name must not be empty` |
| `--kube` not `auto` or `none` | `--kube is "<value>", want "auto" or "none"` |
| `--flow-map-mem-budget=0` | `--flow-map-mem-budget must be positive` |

Environment variables: `NODE_NAME` sets the default of `--node-name` (the DaemonSet populates it from `spec.nodeName`). With `--kube=auto`, the in-cluster client reads the standard `KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`, and mounted service account token.

Exit status: `0` after a clean shutdown (`SIGTERM`, `SIGINT`) or `-h`; `1` when TLS files cannot be read, the health or diagnostic socket cannot be bound, sensors cannot be loaded, the pod cache does not sync, or the Kubernetes client cannot be created; `2` on a flag usage error.

## nucleusd flags

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--grpc-listen` | string | `:7443` | Listen address for `receptord` streams: gRPC over mTLS, or plaintext with `--insecure`. |
| `--http-listen` | string | `:8080` | Listen address for the HTTP API, `/metrics`, and `/healthz`. Always plaintext. |
| `--flush-interval` | duration | `500ms` | Harvest interval directed to every `receptord`. Must be within `100ms..10s`, otherwise startup fails. |
| `--data-dir` | string | empty | Directory for embedded SQLite WAL persistence (and the CA files when `--tls-auto` is set). Empty runs in memory. |
| `--workload-ttl` | duration | `10m` | How long an unseen workload is kept in memory and across restarts (must be > 0). |
| `--persist-interval` | duration | `1s` | Interval between background SQLite WAL syncs when `--data-dir` is set (must be > 0). |
| `--tls-ca` | string | empty | PEM file with the CA that signs `receptord` client certificates. |
| `--tls-cert` | string | empty | PEM file with the server certificate chain. |
| `--tls-key` | string | empty | PEM file with the private key matching `--tls-cert`. |
| `--tls-auto` | bool | `false` | Manage Autonoma CA in `--data-dir`, publish `ca.crt` to `--tls-ca-secret`, auto-rotate in-memory server cert, and approve/sign `receptord` CSRs via `certificates.k8s.io/v1`. Requires `--data-dir`. |
| `--tls-server-hosts` | string | `nucleusd,nucleusd.autonoma-system,nucleusd.autonoma-system.svc,nucleusd.autonoma-system.svc.cluster.local` | Comma-separated DNS/IP SANs for the auto-rotated server certificate. |
| `--tls-signer-name` | string | `autonoma.dev/receptord-client` | `certificates.k8s.io/v1` `signerName` served by `nucleusd` for `receptord` CSRs. |
| `--tls-allowed-username` | string | `system:serviceaccount:autonoma-system:receptord` | Kubernetes username permitted to request `receptord` client certificates (empty allows any). |
| `--tls-namespace` | string | `autonoma-system` | Namespace in which `nucleusd` publishes `--tls-ca-secret`. |
| `--tls-ca-secret` | string | `autonoma-ca` | Secret name in which `nucleusd` publishes `ca.crt`. |
| `--tls-leaf-ttl` | duration | `24h` | Lifetime of auto-rotated server and signed client certificates (must be > 0). |
| `--insecure` | bool | `false` | Serve the gRPC stream in plaintext without authentication (development only; excludes `--tls-*`). |

`nucleusd` requires exactly one transport mode: `--tls-auto` (with `--data-dir`), all three static `--tls-*` flags, or `--insecure`. With TLS, it enforces TLS 1.3 and a client certificate signed by the active CA. In static-file mode it re-checks `--tls-cert` and `--tls-key` at most every 30 s and reloads them on modification time or size changes (a failed reload keeps the previous certificate and logs `tls key pair reload failed, keeping the previous certificate`), reading the CA file once at startup.

```
Usage of nucleusd:
  -flush-interval duration
    	harvest interval directed to every receptord, 100ms..10s (default 500ms)
  -grpc-listen string
    	address the receptords stream to (gRPC over mTLS, or plaintext with --insecure) (default ":7443")
  -http-listen string
    	address of the HTTP API, /metrics and /healthz (default ":8080")
  -insecure
    	serve the gRPC stream in plaintext, without authentication (development only; excludes --tls-*)
  -tls-ca string
    	PEM file with the CA that signs the receptord client certificates
  -tls-cert string
    	PEM file with the server certificate chain
  -tls-key string
    	PEM file with the private key of --tls-cert
```

Flag validation errors are printed as `nucleusd: <error>` with exit status 2:

| Condition | Error |
| --- | --- |
| positional argument | `unexpected argument "<arg>"` |
| interval out of range | `--flush-interval is <value>, want 100ms..10s` |
| neither mode | `no transport security configured: set --tls-ca, --tls-cert and --tls-key, --tls-auto, or --insecure for plaintext gRPC` |
| conflicting modes | `--insecure cannot be combined with --tls-auto`, `--insecure cannot be combined with --tls-ca, --tls-cert or --tls-key`, or `--tls-auto cannot be combined with --tls-ca, --tls-cert or --tls-key` |
| `--tls-auto` without `--data-dir` | `--tls-auto requires --data-dir to persist the Autonoma CA` |
| partial TLS flags | `incomplete TLS configuration: missing <flags> (--tls-ca, --tls-cert and --tls-key are all required)` |

Unreadable TLS files log `gRPC credentials` with `err="load TLS files: ..."`, and a listen failure logs `listen for gRPC` or `listen for HTTP`; both exit with status 1.

## receptorctl flags

`receptorctl` (`cmd/receptorctl/main.go`) queries a local `receptord` instance over its diagnostic Unix domain socket:

```
receptorctl [--socket /run/autonoma/receptord.sock] [--output text|json] [--timeout 5s] <health|features|flows>
```

| Flag | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--socket` | string | `/run/autonoma/receptord.sock` | Path to `receptord`'s diagnostic Unix domain socket. |
| `--output` | string | `text` | Output format: `text` (formatted tables) or `json` (indented JSON matching `internal/diag`). |
| `--timeout` | duration | `5s` | Request timeout. Must be positive. |

Exactly one command argument is required: `health` (`GET /v1/health`), `features` (`GET /v1/features`), or `flows` (`GET /v1/flows`). Exit status is `0` on success or `-h`, `1` on socket/HTTP/decode errors, and `2` on flag or command usage errors.

## Flush interval

`nucleusd` controls the effective harvest interval. Every new stream starts with a settings directive `{flush_interval_ms: <nucleusd --flush-interval>}`, and `receptord` applies it (clamped to `100ms..10s`) starting from the next window. `receptord`'s own `--flush-interval` applies only until its first stream connects. Each change is logged as `flush interval changed`.

## Build-time settings

| Setting | Where | Default | Effect |
| --- | --- | --- | --- |
| `VERSION` | `make images`, build arg of `receptord.Dockerfile` and `nucleusd.Dockerfile` | `dev` | Stamped with `-X main.version=...`; reported in `receptord_version` and `nucleusd starting`. |
| `BPF_FEATURES` | build arg of `receptord.Dockerfile` | empty | Cargo features of `receptord-ebpf`: empty for production, `gate` for the gate object. |
| `BPF_VERIFY` | build arg of `receptord.Dockerfile` | `0` | `1` fails the image build unless the object built from `bpf/` matches `internal/bpfobj/receptord.bpf.o` byte for byte. |
| `BPF_LINKER_VERSION` | `receptord.Dockerfile` and `deploy/dev/Dockerfile` | `0.13.0` | `bpf-linker` release version. |
| `GO_VERSION` | `deploy/dev/Dockerfile` | `1.26.11` | Go version in the dev image. |
| `RUST_NIGHTLY` | `deploy/dev/Dockerfile` | none (required) | Passed by the Makefile from `bpf/rust-toolchain.toml` (`nightly-2026-12-24`). |
| `BPFTOOL_VERSION` | `deploy/dev/Dockerfile` | `7.8.1` | `bpftool` release version in the dev image. |

## Make variables and targets

| Variable | Default |
| --- | --- |
| `DOCKER` | `docker` |
| `IMAGE` | `receptord-dev:latest` |
| `VERSION` | `dev` |

Available targets are `dev-image`, `ensure-image`, `ebpf`, `ebpf-dev`, `ebpf-verify`, `proto`, `test`, `test-priv`, `build`, `images`, `e2e`, `bench`, `matrix`, and `shell`. See [Build system](../developer-guide/build-system.md#make-targets) for what each target runs.

## Scripts: e2e-k3d.sh

`make e2e` runs `scripts/e2e-k3d.sh` with `E2E_DEV_IMAGE=$(IMAGE)` against cluster `autonoma-e2e`, context `k3d-autonoma-e2e`, and namespace `autonoma-system`.

| Variable | Default | Effect |
| --- | --- | --- |
| `E2E_KEEP` | `0` | `1` keeps the cluster afterwards, even if this run created it. A pre-existing cluster is never deleted. |
| `E2E_SECCOMP` | `RuntimeDefault` | `Unconfined` patches the `receptord` DaemonSet seccomp profile after applying. Other values are rejected. |
| `E2E_WORKLOAD_WAIT` | `20` | Seconds the test workload runs before querying `nucleusd`. |
| `E2E_ASSERT_TIMEOUT` | `60` | Seconds allowed for endpoint-discovery checks to pass. |
| `E2E_LOCAL_PORT` | `18080` | Local port for the `nucleusd` HTTP port-forward. |
| `E2E_GRPC_PORT` | `E2E_LOCAL_PORT + 1` (`18081`) | Local port for the temporary `nucleusd` gRPC port-forward used by the mTLS rejection check. |
| `E2E_DEV_IMAGE` | `receptord-dev:latest` | Dev image that provides `bpftool`. |
| `E2E_HARD_KILL` | `0` | `1` sends `SIGKILL` to `receptord` inside the k3d node instead of force-deleting its pod. Accepts `0` or `1`. |
| `E2E_OUT_DIR` | unset | Directory receiving `workloads.json`, `nodes.json`, and `metrics.txt`. |

## Scripts: bench-k3d.sh

`make bench` runs `scripts/bench-k3d.sh` with `BENCH_DEV_IMAGE=$(IMAGE)`.

| Variable | Default | Effect |
| --- | --- | --- |
| `BENCH_QPS` | `5000` | Requested queries per second across all 16 connections. |
| `BENCH_DURATION` | `60` | Seconds per run. |
| `BENCH_RUNS` | `3` | Measured runs per arm, alternating OFF and ON. |
| `BENCH_WARMUP` | `1` | `1` runs one discarded warm-up run first; `0` skips it. |
| `BENCH_SETTLE` | `15` | Seconds to wait after each ON or OFF switch. |
| `BENCH_RESOLUTION` | `0.00001` | `fortio -r`, the latency histogram resolution in seconds. |
| `BENCH_OUT_DIR` | `.bench` | Output directory, with one subdirectory per run. |
| `BENCH_KEEP` | `0` | `1` keeps what the script created; by default it deletes the cluster if it created it, or else only the `bench` namespace. |
| `BENCH_DEV_IMAGE` | `receptord-dev:latest` | Dev image that provides `bpftool`. |
| `BENCH_FORTIO_ARGS` | unset | Extra `fortio load` flags, word-split. |

The script fixes 16 connections, a 5 s probe interval, and its pass/fail thresholds (p99 delta 1.5 %, CPU 2 % of one core, RSS 96 MiB, error rate 0.1 %, and at least 60 % of expected samples). Offline modes that touch no cluster:

```
scripts/bench-k3d.sh --report <runs.tsv>
scripts/bench-k3d.sh --parse-fortio <file>
```

## Scripts: matrix.sh

`make matrix` runs `scripts/matrix.sh` with `DOCKER` and `IMAGE`.

| Variable | Default | Effect |
| --- | --- | --- |
| `MATRIX_VMS` | `ubuntu-2204-x86_64 debian-12-x86_64` | Lima VMs whose failures fail the run. |
| `MATRIX_INFO_VMS` | empty | Informational Lima VMs, marked `(info)`, never failing the run. |
| `MATRIX_SKIP_COLIMA` | unset | `1` skips the `colima` row. |
| `MATRIX_KEEP_RUNNING` | unset | `1` leaves VMs the script started running. |
| `IMAGE`, `DOCKER` | as in the Makefile | Container runtime and dev image used to compile test binaries and run the Colima row. |

## Scripts: gen-certs.sh

`scripts/gen-certs.sh` generates the same mTLS certificate hierarchy locally with `openssl` (ECDSA P-256, 2-year CA, 90-day leaves, 30-day renewal window, 1-hour backdate) for offline development or manual `k3d-autonoma-e2e` setup:

```
scripts/gen-certs.sh [--out DIR] [--force] [--renew] [--other-ca] [--apply]
```

`--out` defaults to `.certs`, `--other-ca` writes an unrelated CA and client certificate for mTLS rejection tests, and `--apply` updates Secrets `autonoma-ca`, `nucleusd-tls`, and `receptord-tls` in namespace `autonoma-system` of context `k3d-autonoma-e2e`.

## Fixed internal limits

These constants are compiled into the binaries rather than exposed as flags.

### receptord internal limits

| Constant / limit | Value | Where | Operational effect |
| --- | --- | --- | --- |
| Batch queue capacity | 64 batches | `queueCapacity`, `internal/agent/agent.go` | While `nucleusd` is unreachable, new batches overwrite the oldest entry and increment `grpc_batches_dropped`. |
| Batch size cap (`max_batch_bytes`) | 256 KiB | `batch.DefaultMaxBytes`, `internal/batch/builder.go` | Windows larger than 256 KiB are split into multiple parts (`window_part` / `window_part_count`). |
| Flow map ceiling and floor | 32,768 max, 1,024 floor | `FLOW_STATS_ENTRIES` in `maps.rs`, `MinFlowMapEntries` in `internal/agent/flowmap.go` | Caps memory on low-CPU hosts and prevents budget scaling from shrinking maps below 1,024 entries on high-CPU hosts. |
| `PRECURSOR_EVENTS` ring buffer | 512 KiB | `PRECURSOR_EVENTS_BYTES`, `maps.rs` | Bounds kernel-to-userspace precursor bursts; full ring increments `ringbuf_events_dropped`. |
| Userspace event buffer | 4,096 events | `eventBufferSize`, `internal/harvest/events.go` | Buffers drained ring-buffer events between harvest ticks; overflows count in `ringbuf_events_dropped`. |
| Map drain chunk size | 256 keys | `drainChunk`, `internal/harvest/harvest.go` | Limits how long each `BPF_MAP_LOOKUP_AND_DELETE_BATCH` syscall holds a hash bucket lock. |
| Pod cache sync timeout | 30 s | `podSyncTimeout`, `internal/agent/agent.go` | Startup fails if the node-scoped Kubernetes pod informer cannot complete its initial list in 30 s. |
| Health probe liveness window | `max(3 × flush_interval, 5s)`, 60 s startup grace | `internal/agent/health.go` | `/healthz` returns `503` if startup exceeds 60 s or a harvest tick stalls past the window. |
| Resource baseline retention | 120 absent windows | `forgetAfter`, `internal/batch/builder.go` | Bounds per-cgroup resource baseline memory and per-window file reads (1 minute at the default 500 ms interval). |
| Cgroup resolver throttle and miss cache | Rescan at most every 1 s; misses cached 30 s (max 4,096) | `internal/cgroups/resolve.go` | Bounds filesystem walks when inotify misses or is unavailable. |
| Client gRPC reconnect backoff | 500 ms doubling to 30 s | `transport.DefaultInitialBackoff`, `DefaultMaxBackoff` | Controls reconnect pacing during `nucleusd` outages; resets after any session that sends or receives data. |
| Client gRPC keepalive | Ping every 30 s, 10 s timeout, active without stream | `internal/agent/agent.go` | Detects dead connections and keeps NAT/conntrack entries alive. |
| Client TLS key-pair reload check | At most every 30 s | `reloadInterval`, `internal/tlsconf/tlsconf.go` | Picks up rotated client Secrets without restarting `receptord`. |
| Diagnostic socket HTTP timeouts | 5 s read header, 30 s idle, 2 s shutdown | `internal/diag/server.go` | Protects the local Unix socket server from stalled clients. |

### nucleusd internal limits

| Constant / limit | Value | Where | Operational effect |
| --- | --- | --- | --- |
| Workload TTL and sweep cadence | 10 min TTL; sweep at most once per minute | `internal/nucleus/store.go` | Drops inactive workloads on reads and periodic ingest sweeps so memory stays bounded. |
| Store capacity caps | 10,000 workloads; 4,096 endpoints and 32 signals per workload | `internal/nucleus/store.go` | Evicts least recently seen workloads or endpoints (and oldest signals) under high cardinality. |
| Server gRPC keepalive | Minimum client ping 20 s; idle ping every 60 s, 20 s timeout | `nucleus.ServerOptions`, `internal/nucleus/server.go` | Matches `receptord`'s 30 s ping cadence and drops dead streams. |
| Server TLS key-pair reload check | At most every 30 s | `reloadInterval`, `internal/tlsconf/tlsconf.go` | Picks up rotated server Secrets without restarting `nucleusd`. |
| HTTP timeouts and shutdown grace | 5 s `ReadHeaderTimeout`, 5 s shutdown grace | `cmd/nucleusd/main.go` | Bounds slow HTTP requests and graceful drain time on `SIGTERM`. |
| Workload filter directives | Not sent by `nucleusd` yet | `cmd/nucleusd/main.go`, `internal/nucleus/server.go` | `receptord` enforces all four directive filter lists (`exclude_namespaces`, `include_namespaces`, `include_cgroup_prefixes`, `exclude_cgroup_prefixes`), but `nucleusd` has no flag to emit them yet. |
