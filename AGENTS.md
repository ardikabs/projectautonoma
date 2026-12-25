# AGENTS.md

Project rules and working agreements for AI agents working in this repository (`projectautonoma`).

## Engineering Principles

- **Prototype stage, fail-fast development.** We do **not** practice TDD here. Build working vertical slices quickly, verify behavior directly against real builds and tests, and iterate fast. Add focused tests where they catch real regressions or prove kernel/ABI behavior, not test-first ceremony.
- **No assumptions.** Never guess kernel layouts, tool capabilities, flags, or API behavior. Verify against source code, BTF, docs, or a quick probe first.
- **Never implement or adopt without verification.** Before introducing a dependency, external image, kernel hook, or architectural change, verify that it actually supports the requirements.
- **Ask when unsure.** If requirements, trade-offs, or scope are ambiguous, stop and ask instead of silently choosing.
- **Propose better ideas.** If you spot a cleaner design, a flaw in a requested approach, or a better alternative, surface it with concrete evidence and let the user decide.

## Git & Workspace Rules

- **No git commits.** Never run `git commit` or `git push`. Leave changes in the working tree for the user to review and commit.
- **No unsolicited E2E or cluster runs.** Do not create/modify k3d/Kubernetes clusters or run `make e2e` / `make bench` unless the user explicitly asks.

## Architecture Guardrails (`receptord` Milestone 1)

- **Passive observation only (`NFR-1`).** Only `BPF_PROG_TYPE_TRACING` (`fentry`, `fexit`, `tp_btf`) and `BPF_PROG_TYPE_TRACEPOINT` programs are allowed. Never attach `XDP`, `TC`, `LSM`, `SOCK_OPS`, `cgroup/*`, or `uprobe`, and never use packet/socket-mutating helpers.
- **Softirq-safe cgroup attribution (`NFR-5`).** Always read socket ownership from `sk->sk_cgrp_data.cgroup->kn->id` via `kread`. Never call `bpf_get_current_cgroup_id()` in v0.1.
- **Kernel portability (`§5.4`).** Rust `aya-ebpf` emits no CO-RE relocations; all kernel struct field reads use userspace BTF offset injection (`internal/kernlayout` -> `RECEPTOR_CONFIG` `.rodata` -> `kread.rs`).
- **ABI discipline.** Keep Rust (`bpf/receptord-ebpf/src/abi.rs`) and Go (`internal/abi/abi.go`) `#[repr(C)]` layouts strictly aligned and verified by `go test ./internal/abi/...`.
- **No BPF pinning (`NFR-3`).** Attach hooks via fd-backed `bpf_link` objects only so process termination detaches everything cleanly.

## Key References

- Specification: `docs/SRS.md`
- Phase-0 kernel matrix & toolchain findings: `docs/phase0-gate.md`
- E2E & benchmark runbook: `docs/mvp-e2e-results.md`
- Technical docs: `docs/autonoma/README.md`
