# Reference

These pages document the flags, HTTP and Unix-socket APIs, gRPC wire schema, BPF ABI, kernel compatibility, Prometheus metrics, and terminology of Autonoma.

| Page | Contents |
| --- | --- |
| [Configuration](configuration.md) | Flags for `receptord`, `nucleusd`, `certgen`, and `receptorctl`, environment variables, build arguments, script knobs (`E2E_*`, `BENCH_*`, `MATRIX_*`), make targets, and internal limits. |
| [HTTP API](api.md) | `nucleusd` endpoints (`/v1/workloads`, `/v1/nodes`, `/metrics`, `/healthz`) and `receptord` health (`/healthz`, `/readyz`) and diagnostic socket (`/v1/health`, `/v1/features`, `/v1/flows`) endpoints. |
| [Wire protocol](wire-protocol.md) | The `autonoma.v1` gRPC service over mTLS or plaintext, messages, split batches, directives and acknowledgements, and the reserved range. |
| [BPF maps and ABI](bpf-maps-and-abi.md) | All 15 production BPF programs and attach points, maps, struct layouts, `KernelLayout`, and `ReceptorConfig`. |
| [eBPF and kernel jargon](bpf-jargon.md) | Plain-English guide to every BPF hook, map type, verifier concept, and Linux socket term used in Autonoma. |
| [Kernel compatibility](kernel-compatibility.md) | Kernel requirements, the tested kernel matrix, the arm64 trampoline limit, and struct-field verification status. |
| [Metrics](metrics.md) | `nucleusd` Prometheus metrics and example PromQL queries. |
| [Glossary](glossary.md) | Terms used across these pages. |
