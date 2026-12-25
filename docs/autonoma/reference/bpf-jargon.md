# eBPF and kernel jargon guide

If you are reading Autonoma's kernel code or documentation for the first time,
you will run into Linux eBPF and networking terms that assume kernel context.
This guide explains every BPF and kernel-networking term used in this
repository, why it matters here, and where to see it in the code.

For Autonoma-specific product terms (such as batch, epoch, workload, or
directive), see the [Glossary](glossary.md). For exact byte offsets and map
capacities, see [BPF maps and ABI](bpf-maps-and-abi.md).

## Contents

1. [Core eBPF and toolchain](#core-ebpf-and-toolchain)
2. [Program types and kernel hooks](#program-types-and-kernel-hooks)
3. [BPF maps and data transfer](#bpf-maps-and-data-transfer)
4. [Linux networking and socket internals](#linux-networking-and-socket-internals)
5. [Security, capabilities, and safety terms](#security-capabilities-and-safety-terms)

---

## Core eBPF and toolchain

### eBPF (Extended Berkeley Packet Filter)
A sandboxed virtual machine inside the Linux kernel. Programs compile to eBPF
bytecode, get verified by the kernel before loading, and JIT-compile to native
CPU instructions (x86_64 or arm64). Autonoma uses eBPF purely as a passive
sensor inside `receptord`, so it can observe every socket on a node without
modifying application containers.

### Verifier
The kernel's static analyzer that runs when `receptord` loads an eBPF program.
It proves every branch terminates, every pointer read is safe, every stack
slot is initialized before use, and every program stays within the 512-byte
stack frame limit. If the verifier rejects a program, nothing is loaded into
the kernel.

### 512-byte stack limit
Every eBPF program gets a tiny 512-byte stack frame. Putting large structs or
Rust `Result<[u8; N], i64>` values on the stack quickly triggers a verifier
rejection. To stay well under 512 bytes (all 15 production programs stay at or
below 248 bytes), `receptord` reads individual fields directly from `.rodata`
(`cfg_loc!`) instead of copying the full 240-byte `RECEPTOR_CONFIG` struct
onto the stack, and uses `kread::read_into` to read directly into output
buffers. See `bpf/receptord-ebpf/src/maps.rs` and `kread.rs`.

### BTF (BPF Type Format) and `.BTF.ext`
Compact debug metadata describing C struct layouts, field offsets, enum
values, and kernel function signatures. Modern Linux kernels expose their own
BTF at `/sys/kernel/btf/vmlinux`. `receptord` reads kernel BTF at startup in
`internal/kernlayout/` to resolve all 29 struct field offsets and to discover
the running kernel's `enum skb_drop_reason` values. The compiled BPF ELF also
carries `.BTF` and `.BTF.ext` sections so the kernel can validate map types
like `SOCK_CTX`.

### CO-RE vs. userspace offset injection
**CO-RE** (Compile Once, Run Everywhere) is the C/libbpf technique where the
compiler records field-relocation entries in `.BTF.ext` and the loader
rewrites BPF instructions for the target kernel's struct layout. Because the
Rust `aya-ebpf` toolchain emits zero CO-RE relocations (`CoreRelocCount = 0`),
Autonoma uses **userspace offset injection** instead: Go resolves each field's
offset and bitfield location from `/sys/kernel/btf/vmlinux`
(`internal/kernlayout/resolve.go`), packs them into the 240-byte
`RECEPTOR_CONFIG` global in `.rodata`, and the Rust sensors read kernel memory
at `base + offset` through `bpf_probe_read_kernel` (`kread.rs`).

### `.rodata` global (`RECEPTOR_CONFIG`)
The read-only data section inside the compiled BPF ELF file. Before loading
programs into the kernel, `cilium/ebpf` overwrites the zeroed
`RECEPTOR_CONFIG` bytes in `.rodata` with the resolved `KernelLayout` offsets
and precursor rate-limit settings. The kernel then freezes that `.rodata` map
as read-only, so the verifier knows injected offsets cannot change at runtime.

### `FieldLoc` and `KernelLayout`
A `FieldLoc` is an 8-byte descriptor (`offset`, `bit_shift`, `bit_size`,
`size`, `present`) telling Rust `kread` how to read one kernel struct field,
whether it is a plain integer or a C bitfield (like `sk_userlocks`).
`KernelLayout` holds all 29 `FieldLoc` entries that the sensors need
(`bpf/receptord-ebpf/src/layout.rs` and `internal/abi/layout.go`).

### BPF helpers and kfuncs
**BPF helpers** are the stable, numbered kernel functions eBPF programs are
allowed to call (such as `bpf_probe_read_kernel`, `bpf_ktime_get_ns`,
`bpf_ringbuf_reserve`, and `bpf_sk_storage_get`). **kfuncs** are newer,
kernel-version-specific C functions exposed via BTF. Autonoma's whitelist check
(`internal/abi/check.go`) bans all kfuncs and all mutating or task-context
helpers (such as `bpf_get_current_cgroup_id`, `bpf_override_return`,
`bpf_send_signal`, `bpf_send_signal_thread`, and `bpf_setsockopt`).

### `bpf_link` and BPF pinning (`bpffs`)
A **`bpf_link`** is a kernel object that ties a loaded BPF program to its hook
point and is owned by a file descriptor in the `receptord` process. **Pinning**
persists a link or map as a file under `/sys/fs/bpf` (`bpffs`) so it survives
process exit. `receptord` deliberately uses fd-backed `bpf_link`s with **no
pinning**: if `receptord` crashes or receives `kill -9`, the kernel closes its
file descriptors and detaches every sensor automatically with zero residue.

### ELF object (`.bpf.o`), `aya-ebpf`, `bpf-linker`, and `cilium/ebpf`
Autonoma splits kernel and userspace across two languages:
- **`aya-ebpf`** (Rust `#![no_std]`): writes the kernel programs under
  `bpf/receptord-ebpf/`.
- **`bpf-linker`**: links LLVM bitcode for target `bpfel-unknown-none` into
  the committed ELF object `internal/bpfobj/receptord.bpf.o`. Passing
  `--disable-expand-memcpy-in-order` forces LLVM to inline `memset` and
  `memcpy` instead of emitting global BPF-to-BPF calls that fail verification.
- **`cilium/ebpf`** (Go): parses the embedded ELF object, rewrites
  `RECEPTOR_CONFIG`, creates maps, loads programs, and manages `bpf_link`s
  (`internal/bpfload/load.go`).

### `bpftool`
The standard Linux command-line utility for inspecting loaded eBPF programs,
maps, links, and BTF on a host (`bpftool prog show`, `bpftool map show`). The
dev image (`receptord-dev:latest`) includes `bpftool` so test scripts can
verify that all `receptord` programs and maps disappear after teardown.

---

## Program types and kernel hooks

### `BPF_PROG_TYPE_TRACING`
The read-only kernel tracing program class that Autonoma uses for every
production sensor. It includes `tp_btf`, `fentry`, and `fexit`. Programs of
this type can observe kernel arguments and return values without mutating
packets or sockets.

### `tp_btf` (BTF-enabled raw tracepoint)
A hook attached to a predefined kernel tracepoint (such as
`sock/inet_sock_set_state`, `tcp/tcp_probe`, `tcp/tcp_retransmit_skb`, or
`skb/kfree_skb`) where the kernel exposes typed BTF arguments instead of a
generic byte buffer. `tp_btf` works on every supported Linux kernel and CPU
architecture (both x86_64 and arm64 5.15+). Autonoma's four required sensors
(`tcp_set_state`, `tcp_probe`, `tcp_retransmit`, and `skb_drop` on 5.17+) are
all `tp_btf`.

### `fentry` and `fexit`
Tracing hooks that attach to the entry (`fentry`) or return (`fexit`) of a
kernel function, with `fexit` also receiving the function's return value as
its final context argument. Autonoma uses 11 optional `fentry`/`fexit`
programs for UDP accounting (`udp_sendmsg`, `udp_v6_sendmsg`, `udp_recv`),
synchronous TCP `connect()` errors (`tcp_v4_conn_in`, `tcp_v6_conn_in`,
`tcp_v4_connect`, `tcp_v6_connect`), send-path TCP snapshots (`tcp_sendmsg` on
`tcp_sendmsg_locked`), and listen-queue overflows (`tcp_conn_req`,
`tcp_v4_syn_recv`, `tcp_v6_syn_recv`).

### BPF trampoline and ftrace direct calls
When an `fentry` or `fexit` program attaches to a kernel function, the kernel
generates a small native jump stub called a **BPF trampoline** and patches the
function's ftrace call site to jump directly into it (**ftrace direct calls**,
enabled by `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`). This avoids the trap
overhead of legacy `kprobes`. Linux gained arm64 ftrace direct calls in kernel
6.4, which is why arm64 kernels older than 6.4 reject `fentry`/`fexit` with
`ENOTSUPP` and why `receptord` treats trampoline sensors as optional groups
(`agent.OptionalPrefixes`).

### `kprobe` / `uprobe` and `pt_regs`
Older breakpoint-based probes for kernel functions (`kprobe`) or userspace
binaries (`uprobe`) that inspect raw CPU registers (`struct pt_regs`), making
BPF code architecture-specific. Autonoma forbids both in Milestone 1: all
sensors use architecture-neutral BTF tracing contexts instead.

### Forbidden mutating hooks (`XDP`, `TC`, `LSM`, `sock_ops`, `cgroup/*`)
Program types capable of dropping packets, altering socket options, or
enforcing policy:
- **`XDP`** (eXpress Data Path) and **`TC`** (Traffic Control): packet-level
  ingress/egress hooks that can drop or rewrite skbs.
- **`LSM`** (Linux Security Modules): security enforcement hooks that can deny
  syscalls.
- **`sock_ops`** and **`cgroup/*`**: cgroup-attached hooks that mutate
  per-socket BPF callback flags or intercept `connect()`/`sendmsg()`.

Milestone 1 is strictly passive ("watch, never react"), so
`abi.CheckWhitelist` rejects any ELF containing these program types.
(Milestone 2 plans to introduce `cgroup/connect*` and `cgroup/sendmsg*` for
opt-in outbound gating.)

---

## BPF maps and data transfer

### BPF map
A kernel-allocated data structure shared between eBPF programs and userspace.
All maps in `receptord` are defined in `bpf/receptord-ebpf/src/maps.rs` with
`#[btf_map]` and validated against Go's struct sizes in `internal/abi/check.go`
before loading.

### `LRU_PERCPU_HASH` (`FLOW_STATS_0`, `FLOW_STATS_1`)
A hash map that keeps an independent value slot per CPU (zero lock contention
on updates) and automatically evicts the least-recently-used entry when full
instead of failing inserts. `receptord` keeps two of them so userspace can
flip `FLOW_EPOCH[0]` and drain the inactive map without racing against kernel
writes.

### Possible CPUs (`PossibleCPU`)
Per-CPU BPF maps allocate memory for every CPU slot the kernel could ever
bring online (`ebpf.PossibleCPU()`), not just the CPUs online right now. On
hosts with high `possible_cpus` (such as cloud VMs or large servers), two
32,768-entry per-CPU flow maps could exceed the pod's 256 MiB memory limit.
`receptord` therefore scales map capacity to stay within
`--flow-map-mem-budget` (default 128 MiB). See `internal/agent/flowmap.go`.

### `BPF_MAP_LOOKUP_AND_DELETE_BATCH` (chunked drain)
A kernel syscall that reads and atomically deletes up to 256 keys from a hash
map in a single trip to kernel space (`internal/harvest/harvest.go`). Chunking
bounds per-CPU read buffers and keeps hash bucket lock hold times tiny. On
kernels where batch lookup-and-delete is unsupported, the harvester falls back
to iterate-and-delete.

### `SK_STORAGE` (`SOCK_CTX`)
A special BPF map (`BPF_MAP_TYPE_SK_STORAGE`, created with `BPF_F_NO_PREALLOC`)
that attaches a 64-byte `SockCtx` struct directly to a kernel `struct sock`.
The kernel automatically frees that storage when the socket is destroyed, so
`receptord` never leaks per-socket state even on abrupt disconnects. `SOCK_CTX`
stores each socket's flow direction, canonical `FlowKey`, last TCP counter
snapshot, and state flags (`ATTEMPT_RECORDED`, `ZW_LOCAL_ACTIVE`,
`ZW_REMOTE_ACTIVE`, `DIRECTION_SET`, `IN_CONNECT`).

### `RINGBUF` (`PRECURSOR_EVENTS`)
A lockless multi-producer, single-consumer kernel ring buffer (`512 KiB`) for
streaming discrete 48-byte `PrecursorEvent` structs asynchronously to
userspace. If the ring fills up, `reserve()` fails immediately without
blocking the kernel thread and increments `RECEPTOR_TELEMETRY.ringbuf_dropped`.

### `PERCPU_ARRAY` (`PRECURSOR_RATELIMIT`, `RECEPTOR_TELEMETRY`)
A fixed-size per-CPU array indexed by `0`. Because each CPU writes only to its
own slot, `receptord` can run the per-CPU token-bucket rate limiter
(`RateLimitState`, default 2,000 events/s/CPU, burst 256) and increment
self-health counters (`ringbuf_dropped`, `skb_events_filtered`,
`sock_ctx_misses`, `precursor_ratelimited`) with zero atomic contention.

### `HASH` (`DROP_REASON_FILTER`) and `ARRAY` (`FLOW_EPOCH`)
- **`FLOW_EPOCH`**: a 1-entry array holding `0` or `1` to select the active
  flow map; written only by userspace on each harvest tick.
- **`DROP_REASON_FILTER`**: a 512-entry hash map populated at startup by Go
  from `/sys/kernel/btf/vmlinux` with every actionable `skb_drop_reason` code.
  `skb_drop` checks this map before running the rate limiter so benign drops
  do not burn rate-limit tokens.

---

## Linux networking and socket internals

### Softirq context (`NET_RX_SOFTIRQ` / `NET_TX_SOFTIRQ`)
Linux processes incoming network packets, TCP timers, and socket state changes
in software interrupt (**softirq**) context rather than inside the application
process. In softirq, the "current" thread is whatever unrelated process
happened to be interrupted on that CPU, so calling
`bpf_get_current_cgroup_id()` attributes traffic to the wrong container.
Autonoma therefore forbids `bpf_get_current_cgroup_id()` and reads the true
socket owner from `sk->sk_cgrp_data.cgroup->kn->id` instead.

### `struct sock` (`sk`), `sock_common`, `tcp_sock` (`tp`), and `inet_connection_sock` (`icsk`)
Linux layers socket structs by embedding one inside the next at offset 0:
`struct sock_common` (IP addresses, ports, family, TCP state) sits inside
`struct sock` (`sk_cgrp_data`, `sk_userlocks`, `sk_protocol`, `sk_err`,
`sk_ack_backlog`, `sk_max_ack_backlog`), which sits inside
`struct inet_connection_sock` (`icsk_accept_queue.qlen`), which sits inside
`struct tcp_sock` (`srtt_us`, `snd_wnd`, `rcv_wnd`, `bytes_acked`,
`bytes_received`, `segs_out`, `segs_in`). Because each inner struct starts at
offset 0, a single `sk` pointer reaches fields at any layer via the resolved
BTF offset.

### `sk_fullsock` (`TCP_TIME_WAIT` and `TCP_NEW_SYN_RECV`)
Not every `skb->sk` pointer in `kfree_skb` points to a full `struct sock`.
Early-demuxed packets can reference a miniature `struct inet_timewait_sock`
(`sk_state == 6`) or `struct request_sock` (`sk_state == 12`), which only
contain `struct sock_common` and have no `sk_cgrp_data`, `sk_userlocks`, or
`sk_protocol`. `skb_drop` checks `sk_state` first so it never reads past
`sock_common` into unrelated slab memory.

### `sk_buff` (`skb`)
The kernel's packet descriptor struct passed to `kfree_skb`, `tcp_probe`,
`tcp_retransmit_skb`, and `skb_consume_udp`. Sensors use `skb->head` plus
`skb->network_header` and `skb->transport_header` to parse IPv4/IPv6 and
TCP/UDP headers directly, after checking `skb->protocol` (`ETH_P_IP` or
`ETH_P_IPV6`) to skip non-IP frames such as ARP.

### `sk_userlocks`, `SOCK_BINDPORT_LOCK`, `SOCK_BINDADDR_LOCK`, and `sk_clone_lock`
Linux stores a 4-bit bitfield in `sk->sk_userlocks` tracking what the
application explicitly locked via `bind()`:
- `SOCK_BINDADDR_LOCK` (`4`): explicit local IP address bound.
- `SOCK_BINDPORT_LOCK` (`8`): explicit non-zero local port bound.

For UDP sockets and listening TCP sockets, `SOCK_BINDPORT_LOCK` distinguishes
a server bound to a service port (`INGRESS`) from an unbound client (`EGRESS`).
However, when Linux accepts an inbound TCP connection, `sk_clone_lock()`
explicitly strips `SOCK_BINDPORT_LOCK` from the cloned child socket while
preserving `sk_max_ack_backlog > 0` from the listening parent (active client
sockets never call `listen()` and always have `sk_max_ack_backlog == 0`).
`direction_for_unobserved` (`bpf/receptord-ebpf/src/sensors/common.rs`)
therefore checks both `SOCK_BINDPORT_LOCK` and `sk_max_ack_backlog > 0`.

### `tcp_sendmsg_locked` and `lock_sock`
The kernel's `tcp_sendmsg()` acquires `lock_sock(sk)`, calls
`tcp_sendmsg_locked()`, and releases the lock. Attaching `fexit` to
`tcp_sendmsg` runs *after* `release_sock(sk)`, where softirq `tcp_probe` can
race on `SOCK_CTX`. Autonoma therefore attaches `tcp_sendmsg` to
`fexit/tcp_sendmsg_locked` (inside the socket lock) and guards counter
advances monotonically in `bpf/receptord-logic/src/lib.rs`.

### Accept queue vs. SYN queue and SYN cookies
A listening TCP socket tracks two queues before a connection reaches user
code:
- **SYN queue** (`icsk_accept_queue.qlen` / request queue): half-open
  connections waiting for the client's final ACK. When full,
  `tcp_conn_request` emits `LISTEN_OVERFLOW` with `reason_code = 2` (the
  kernel may answer with a **SYN cookie** if `tcp_syncookies` is enabled).
- **Accept queue** (`sk_ack_backlog` vs. `sk_max_ack_backlog`): completed
  handshakes waiting for the application to call `accept()`. When full,
  `tcp_conn_request` or `tcp_v4/v6_syn_recv_sock` emits `LISTEN_OVERFLOW` with
  `reason_code = 1` and the kernel drops the connection.

### Zero-window (`rcv_wnd` / `snd_wnd`) and edge triggering
TCP flow control advertises how many bytes each side can accept. When
`tcp_sock.rcv_wnd == 0`, the local container has stopped draining its receive
buffer (`SIGNAL_ZERO_WINDOW_LOCAL`). When `tcp_sock.snd_wnd == 0`, the remote
peer has stalled (`SIGNAL_ZERO_WINDOW_REMOTE`). Both signals are
**edge-triggered**: `tcp_probe` sets a flag bit in `SOCK_CTX` on the first
zero observation and only emits again after the window reopens (`> 0`).

### `skb_drop_reason`
An enum introduced in Linux 5.17 as an argument to the `skb/kfree_skb`
tracepoint explaining why the kernel freed a packet (such as
`SKB_DROP_REASON_NO_SOCKET`, `SKB_DROP_REASON_SOCKET_RCVBUFF`, or
`SKB_DROP_REASON_QDISC_DROP`). Because enum integer values shift between
kernel releases, `receptord` never hardcodes numbers; it reads
`enum skb_drop_reason` from kernel BTF at startup and excludes benign values
(`SKB_NOT_DROPPED_YET`, `SKB_CONSUMED`, `SKB_DROP_REASON_NOT_SPECIFIED`,
`SKB_DROP_REASON_SOCKET_CLOSE`).

### `kernfs_node` (`kn->id`) and cgroup v2 host namespace
Every cgroup v2 directory is backed by a kernel `struct kernfs_node` whose
64-bit `id` matches the directory's inode number on 64-bit Linux. That ID
belongs to the **host** cgroup namespace, not a container's isolated
`/sys/fs/cgroup`. `receptord` therefore mounts the host cgroup v2 hierarchy
read-only at `/host/sys/fs/cgroup` and watches it with Linux `inotify`
(`internal/cgroups/watch_linux.go`) to map kernel `cgroup_id`s back to pods
and systemd units.

---

## Security, capabilities, and safety terms

### `CAP_BPF` and `CAP_PERFMON` (without `CAP_NET_ADMIN`)
Linux splits BPF privileges into fine-grained capabilities:
- **`CAP_BPF`**: allows creating BPF maps and loading BPF programs.
- **`CAP_PERFMON`**: allows loading tracing programs (`tp_btf`, `fentry`,
  `fexit`) and reading kernel memory with `bpf_probe_read_kernel`.
- **`CAP_NET_ADMIN`**: needed for network-mutating hooks (`XDP`, `TC`,
  `sock_ops`, `cgroup/*`) and `netfilter`. Because `receptord` v0.1 is
  strictly passive, it drops all capabilities except `CAP_BPF` and
  `CAP_PERFMON` and runs with `privileged: false`.

### Seccomp (`RuntimeDefault` vs. `Unconfined`)
Linux's syscall filter. Container runtimes apply a default seccomp profile
(`RuntimeDefault`) that blocks dangerous syscalls unless a container holds the
matching capability. `deploy/k8s/base/receptord.yaml` requests
`RuntimeDefault` (with `E2E_SECCOMP=Unconfined` available as a fallback if a
runtime's default profile blocks `bpf(2)` despite `CAP_BPF`).
