# Developer guide

These pages cover how Project Autonoma is put together, how to build the BPF
objects and Go binaries, and how to test changes safely. If you have not built
the repository yet, start with [Getting started](../getting-started.md) to set
up the Docker dev container first.

## Where to look

| Page | Covers |
| --- | --- |
| [Architecture](architecture.md) | Data plane and control plane layout, startup sequence, the end-to-end telemetry pipeline, epoch-flip harvesting, direction rules, and current prototype boundaries. |
| [Repository layout](repo-layout.md) | Directory map of the Rust BPF workspace, Go commands, internal packages, manifests, and scripts. |
| [Build system](build-system.md) | Makefile targets, the arm64-pinned canonical BPF build, committed `.bpf.o` files, container images, and fast local iteration with `ebpf-dev`. |
| [BPF development](bpf-development.md) | Writing Aya sensors, userspace BTF offset injection (`kread`), verifier pitfalls, the program whitelist, ABI layout checks, and adding fields or sensors. |
| [Testing](testing.md) | Go and Rust unit tests, privileged kernel tests, the multi-kernel Lima matrix, and the k3d end-to-end and benchmark scripts. |
| [Conventions](conventions.md) | Day-to-day workflow, Go, Rust, shell, and documentation practices used across the repo. |

All cross-component contracts live under the [reference docs](../reference/README.md),
including the binary map layouts in [BPF maps and ABI](../reference/bpf-maps-and-abi.md)
and the gRPC schema in [Wire protocol](../reference/wire-protocol.md).
