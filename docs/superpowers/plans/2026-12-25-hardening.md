# Hardening Implementation Plan (mTLS, receptord health, CI)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the MVP safe to run outside a throwaway k3d cluster:
- mutually authenticated TLS on the receptord→nucleusd stream (SRS FR-4.1);
- a receptord liveness/readiness endpoint, so a wedged agent is restarted;
- a CI pipeline that enforces the checks the SRS says must run "in CI" (AC-1, NFR-1).

**Architecture:**
- **TLS config:** a small `internal/tlsconf` package builds TLS 1.3 client and server configs from PEM files (CA, cert, key) and reloads them when the files change, for Secret rotation.
  - nucleusd requires and verifies client certificates signed by the CA.
  - receptord verifies nucleusd's server certificate against the CA and the expected server name.
  - Plaintext remains available only behind an explicit `--insecure` on both binaries.
- **Certificates for k3d:** a script generates a throwaway CA plus server and client certs and loads them as Kubernetes Secrets.
- **Health:** receptord serves `/healthz` (the loop is ticking) and `/readyz` (BPF is loaded and the first batch was built) on a pod port.
- **CI:** GitHub Actions runs vet, unit tests, the drift checks (proto, BPF object), image builds and the privileged BPF tests. Hosted Ubuntu runners have a BTF kernel and allow privileged Docker.

**Tech Stack:** Go 1.26.11 `crypto/tls`, grpc-go `credentials`, openssl (cert script), GitHub Actions (`ubuntu-24.04` runners), existing Makefile targets.

**Spec:** `docs/SRS.md` FR-4.1, AC-1, NFR-1, NFR-3. Baseline: `docs/superpowers/plans/2026-12-25-mvp-e2e.md` (MVP; plaintext was a documented deviation).

## Global Constraints

- **TLS:**
  - TLS 1.3 minimum.
  - nucleusd uses `tls.RequireAndVerifyClientCert`.
  - receptord sets `ServerName` to the `--tls-server-name` flag (default `nucleusd.autonoma-system.svc`).
  - No `InsecureSkipVerify` anywhere.
- **Startup modes:** each binary starts only if TLS flags are complete (`--tls-ca`, `--tls-cert`, `--tls-key`) or `--insecure` is set. Setting both, or neither, is a startup error with a clear message.
- **Rotation:** certificate files are re-read when their modification time changes, checked at most every 30 s. A failed reload keeps the previous certificate and logs a Warn.
- **receptord health:**
  - Flag `--health-listen=:9090`.
  - `/healthz` is 200 iff the harvest loop completed a tick within `max(3 × flush interval, 5 s)`.
  - `/readyz` is 200 iff BPF is loaded and at least one batch has been built.
  - Both are plain HTTP, GET only, and carry no data.
- **Manifests:**
  - The default deploy uses mTLS (Secrets `nucleusd-tls`, `receptord-tls`, `autonoma-ca`, mounted read-only).
  - `--insecure` survives only as an opt-in kustomize overlay (`deploy/k8s/overlays/insecure`).
  - Every `kubectl` command in docs and scripts stays pinned to `--context k3d-autonoma-e2e`.
- **Carried over:** no `git add`/`commit` by agents (the user commits); no clusters or e2e runs by agents; prepare-only for cluster-touching scripts.

## Review Focus

1. A client certificate not signed by the CA is rejected by nucleusd at the TLS handshake, and receptord logs a clear error and keeps retrying with backoff. Test in Task 2.
2. The nucleusd server certificate presents the wrong name, so receptord refuses. Test in Task 3.
3. A rotated certificate file is picked up without a restart, and a half-written or invalid file does not take the process down. Test in Task 1.
4. The harvest loop is wedged (Build blocks), so `/healthz` turns 503 within the window and the kubelet restarts the pod. Test in Task 4 with an injected stall.
5. A CI run on a fork or pull request never needs secrets, and the privileged job only runs on the hosted runner. Check in Task 6.

---

### Task 1: `internal/tlsconf` — reloadable TLS configs

**Files:** Create `internal/tlsconf/tlsconf.go`, `internal/tlsconf/tlsconf_test.go`, `internal/tlsconf/testcerts_test.go` (generates test CAs and certs in memory with `crypto/x509`).

**Interfaces:**
- `type Files struct { CA, Cert, Key string }`
- `func ServerConfig(f Files, opts ...Option) (*tls.Config, error)`: `ClientAuth` is RequireAndVerifyClientCert, ClientCAs come from the CA file, and `GetCertificate` serves the reloaded certificate.
- `func ClientConfig(f Files, serverName string, opts ...Option) (*tls.Config, error)`: RootCAs come from the CA file, and `GetClientCertificate` serves the reloaded certificate.
- `func WithClock(func() time.Time) Option` and `func WithLogger(*slog.Logger) Option`, for tests.

- [ ] **Step 1: Write the failing tests:**
  - handshake succeeds with matching CA, cert and key;
  - a client certificate from a different CA is rejected;
  - a server name mismatch is rejected;
  - rotation: rewrite the cert files with a new certificate and advance the clock past 30 s, and the next handshake presents the new serial;
  - a corrupt rewrite keeps the old certificate and logs one Warn;
  - a TLS version below 1.3 is refused.
- [ ] **Step 2:** `go test ./internal/tlsconf/` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `go test -race ./internal/tlsconf/` → PASS.
- [ ] **Step 5:** Suggested commit message: `feat(tlsconf): reloadable TLS 1.3 client/server configs for mTLS`.

### Task 2: nucleusd serves mTLS

**Files:** Modify `cmd/nucleusd/main.go`, `cmd/nucleusd/main_test.go`, `internal/nucleus/server.go` (if `ServerOptions` needs a creds parameter).

**Interfaces:**
- New flags: `--tls-ca`, `--tls-cert`, `--tls-key`, `--insecure`, with the mode rules from Global Constraints.
- The gRPC server uses `credentials.NewTLS(tlsconf.ServerConfig(...))`.
- The HTTP API on 8080 stays plaintext (it is read-only and in-cluster; this is noted in the runbook as remaining exposure).

- [ ] **Step 1: Write the failing tests:**
  - flag-mode table: complete TLS is OK; `--insecure` is OK; both is an error; neither is an error; partial TLS is an error;
  - a loopback end-to-end test with the Task 1 test certs: a good client streams a batch and receives a directive;
  - a bad-CA client fails the handshake and nucleusd logs it at Info.
- [ ] **Step 2:** Run the tests, see them FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the tests, see them PASS.
- [ ] **Step 5:** Suggested commit message: `feat(nucleusd): require mTLS on the ingest stream`.

### Task 3: receptord dials mTLS

**Files:** Modify `cmd/receptord/main.go`, `cmd/receptord/main_test.go`, `internal/agent/agent.go`, `internal/agent/agent_test.go`.

**Interfaces:**
- New flags: `--tls-ca`, `--tls-cert`, `--tls-key`, and `--tls-server-name` (default `nucleusd.autonoma-system.svc`).
- `--insecure` is now optional, following the mode rules.
- `agent.Config` gains `TLS *tlsconf.Files` and `ServerName string`. Credentials are passed through the existing `transport.WithDialOptions`, and keepalive stays as it is.

- [ ] **Step 1: Write the failing tests:**
  - flag-mode table;
  - an unprivileged test that dials a TLS gRPC server built with the test certs (in-process, no BPF) through the agent's dial-option builder: a good CA succeeds; a wrong server name fails; an untrusted CA fails;
  - the error text names the cause.
- [ ] **Step 2:** Run the tests, see them FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `make test test-priv` → PASS. The privileged agent test keeps `--insecure`.
- [ ] **Step 5:** Suggested commit message: `feat(receptord): dial nucleusd with mTLS`.

### Task 4: receptord health endpoint and probes

**Files:** Create `internal/agent/health.go`, `internal/agent/health_test.go`. Modify `internal/agent/agent.go`, `cmd/receptord/main.go`, `deploy/k8s/receptord.yaml`.

**Interfaces:**
- `--health-listen` (default `:9090`, empty disables).
- The loop records `lastTick` and `ready` atomically.
- `http.Server` with `ReadHeaderTimeout` 5 s.
- DaemonSet probes:
  - `livenessProbe`: httpGet `/healthz` :9090, `periodSeconds` 10, `failureThreshold` 3, `initialDelaySeconds` 40. That covers the pod-cache sync of up to 30 s and BPF load.
  - `readinessProbe`: httpGet `/readyz`.
  - A named container port `health`.

- [ ] **Step 1: Write the failing tests:**
  - `/healthz` is 200 while ticking, and 503 after an injected stall longer than the window (clock injected);
  - `/readyz` is 503 before the first batch and 200 after;
  - methods other than GET get 405.
- [ ] **Step 2:** Run the tests, see them FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the tests, see them PASS, and run `kustomize build deploy/k8s`.
- [ ] **Step 5:** Suggested commit message: `feat(receptord): liveness and readiness endpoints with DaemonSet probes`.

### Task 5: certificates, manifests and runbook (prepare only)

**Files:**
- Create `scripts/gen-certs.sh`. It uses openssl, writes into a git-ignored `.certs/`, and its idempotent `--apply` mode creates the Secrets with `kubectl --context k3d-autonoma-e2e`.
- Modify `deploy/k8s/nucleusd.yaml` and `deploy/k8s/receptord.yaml`: Secret volumes and TLS args.
- Create `deploy/k8s/overlays/insecure/` (a patch restoring `--insecure`).
- Modify `scripts/e2e-k3d.sh` (generate and apply certs before deploy; a new check that a client with a wrong-CA cert is refused, via an extra short-lived pod using a cert from a second CA), `docs/mvp-e2e-results.md`, and `.gitignore`.

Certificates:
- CA: 2 years.
- Server: SANs `nucleusd`, `nucleusd.autonoma-system`, `nucleusd.autonoma-system.svc` and `nucleusd.autonoma-system.svc.cluster.local`.
- Client: CN `receptord`, ExtKeyUsage clientAuth.
- Key: ECDSA P-256.
- Lifetime: 90 days for leaves.

- [ ] **Step 1:** Write the script, manifests and overlay.
- [ ] **Step 2: Offline validation:**
  - `bash -n` and `shellcheck`;
  - `kustomize build deploy/k8s` and `kustomize build deploy/k8s/overlays/insecure`;
  - run `scripts/gen-certs.sh` without `--apply` into a scratch dir and check with `openssl verify` that the leaf chains to the CA and the SANs are present.
- [ ] **Step 3:** Update the runbook: how certs are made, how to rotate them, and the remaining exposure (the plaintext read-only HTTP API).
- [ ] **Step 4:** Suggested commit message: `feat(deploy): mTLS secrets, cert generation script and insecure overlay`.

### Task 6: CI pipeline (GitHub Actions)

**Files:** Create `.github/workflows/ci.yml`. Modify the `Makefile` (add `proto-check`: regenerate, then `git diff --exit-code -- api/`; add `ci-unit` and `ci-priv` aliases if useful).

Jobs, on `push` and `pull_request`, with no secrets used anywhere:
1. **`unit`:** checkout; set up Docker buildx with GHA cache; `make dev-image`; `make test`; `make proto-check`; `GOOS=linux CGO_ENABLED=0 go vet ./...` (with and without `-tags privileged`); `gofmt -l` must be empty; `shellcheck` on `scripts/*.sh`; `kustomize build` on all kustomizations.
2. **`ebpf`:** `make ebpf-verify`. This is the drift check of the committed object against the source, and it also runs the NFR-1 whitelist through `go test ./internal/abi/...` against the committed objects.
3. **`images`:** `make images`; no push.
4. **`priv`:** on `ubuntu-24.04` (a hosted runner with a BTF kernel), `make test-priv`. It records `uname -r` and `ls /sys/kernel/btf/vmlinux` in the job summary. If the runner kernel lacks BTF, the job fails with that message rather than skipping silently.
- Concurrency: cancel in-progress runs for the same ref. Timeouts: 30 min per job.

- [ ] **Step 1:** Write the workflow and Makefile targets.
- [ ] **Step 2: Offline validation:**
  - YAML lint (`actionlint` if available in the dev image, else `python3 -c 'import yaml'` parse);
  - `make proto-check` locally (must pass on a clean tree, and be shown to fail after a deliberate edit that is then reverted).
- [ ] **Step 3:** Add a README section "CI" in the runbook covering what each job proves, and the fact that the matrix (5.15 and 6.1) remains a manual `make matrix`.
- [ ] **Step 4:** Suggested commit message: `ci: unit, ebpf drift, image and privileged BPF test jobs`.
