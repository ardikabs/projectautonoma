# Conventions

These conventions reflect how the codebase is written today. Follow them when
adding or changing code.

## Engineering workflow

Project Autonoma is in a prototype, fail-fast stage. Per `AGENTS.md`, we do not
practice test-driven development here. Build working vertical slices directly,
verify behavior against real builds and tests, and add focused tests where they
catch regressions or prove ABI and kernel behavior (including privileged tests
for code that loads or interacts with BPF).

Package and function doc comments reference the relevant SRS requirement IDs
(such as `SRS FR-4.1`, `NFR-4`, or `§5.3`) where they clarify why a constraint
exists. If a component intentionally deviates from the SRS, document that
deviation in the code comment.

Generated outputs live in git: the BPF objects under `internal/bpfobj/` and the
generated protobuf code under `api/autonoma/v1/`. Whenever you edit `bpf/` or
`proto/`, regenerate them with `make ebpf` or `make proto` in the same change.

Every `kubectl` command in scripts and docs must pin
`--context k3d-autonoma-e2e` (scripts use a `kc` wrapper), and cluster creation
must pass `--kubeconfig-switch-context=false`. Developer machines often hold
production kubeconfig contexts, so an unpinned `kubectl` call is unsafe.

## Go

- Wrap errors with `%w` and state what failed, for example
  `fmt.Errorf("load kernel BTF: %w", err)` or `"attach program %s: %w"`. Define
  sentinel errors as package variables (`bpfload.ErrMissingCaps`,
  `agent.ErrTransportMode`), and combine independent failures with
  `errors.Join` so a single error reports every problem (`abi.CheckMapSizes`,
  `kernlayout.Resolve`).
- Log with `log/slog` using the text handler on stderr. Keep log messages as
  short lowercase phrases (`"receptord started"`, `"telemetry stream down"`)
  and pass dynamic values as key-value attributes (`"program", name`).
- Keep `main` functions to `os.Exit(run(os.Args[1:]))`. Write `parseFlags` (or
  `parseArgs`) as a pure function of arguments and injected environment so it
  can be unit tested directly. Use exit code 0 for success or `-h`, 2 for flag
  or usage errors, and 1 for runtime failures.
- Expose test seams as unexported package variables or struct fields that tests
  swap in place: `bpfload.attachFunc`, `agent.instantiate`, `Harvester.batch`,
  `Client.session`, `Client.wait`, and `cgroups.WithClock`.
- Bound every queue, buffer, and cache, and count drops when limits are hit:
  the batch queue (64), event reader buffer (4096), cgroup resolver negative
  cache (4096), store endpoints per workload (4096), store workloads (10000),
  and signals per workload (32).
- Name Go ABI struct fields with Go initialisms (`CgroupID`, `RemoteIP`,
  `KnID`) so `TestGoFieldsMatchBTF` maps them cleanly from Rust snake_case
  names.
- Put privileged kernel tests in `*_priv_test.go` files guarded by
  `//go:build privileged`.

## Rust (BPF)

- Mark every ABI struct `#[repr(C)]`, add explicit `_pad` fields instead of
  relying on implicit alignment padding, and assert total size and every field
  offset with `assert_layout!`.
- Keep pure logic in `receptord-logic` with `#[inline(always)]`, constant-index
  arrays only, and host unit tests.
- Read kernel struct fields exclusively through `kread` with an injected
  `FieldLoc`. Never hardcode kernel offsets and never call
  `bpf_get_current_cgroup_id()`.
- Treat every map and program symbol name as part of the userspace contract, and
  keep program names to at most 15 characters.
- Use `wrapping_add` for counters so arithmetic overflow can never generate a
  panic branch.

## Shell scripts

- Start every script with `set -euo pipefail`, define `log` and `die` helpers,
  and register cleanup with `trap`.
- Report an unevaluable check as a `FAIL` line rather than silently skipping it
  (for example, `skip_fail` in `scripts/e2e-k3d.sh`).
- Agents do not run cluster-touching scripts (`make e2e`, `make bench`) unless
  the user explicitly asks; leave those for the user to run and review.

## Documentation

- Describe what the code actually does today. Mark planned work clearly as
  planned and link to its plan document when one exists.
- Pin cluster commands to `--context k3d-autonoma-e2e`, or use a clear
  `<your-context>` placeholder with a warning whenever a command targets a
  user's own cluster.
