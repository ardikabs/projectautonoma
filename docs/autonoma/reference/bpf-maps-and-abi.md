# BPF maps and ABI

This page specifies the binary contract shared between the Rust eBPF object (`bpf/receptord-ebpf`) and the Go userspace loader (`internal/abi`). Every struct is `#[repr(C)]` with no implicit padding, and both sides assert exact sizes and offsets; see [BPF development](../developer-guide/bpf-development.md#abi-layout-rules).

## Programs

The production object `internal/bpfobj/receptord.bpf.o` contains 13 programs (`TestProductionProgramSet` in `internal/agent/programs_test.go` pins this exact set):

| Program | Type | Attach point | Group | Source |
| --- | --- | --- | --- | --- |
| `tcp_set_state` | `tp_btf` | `inet_sock_set_state` | required | `sensors/tcp.rs` |
| `tcp_probe` | `tp_btf` | `tcp_probe` | required | `sensors/tcp.rs` |
| `tcp_retransmit` | `tp_btf` | `tcp_retransmit_skb` | required | `sensors/tcp.rs` |
| `skb_drop` | `tp_btf` | `kfree_skb` | conditional (loaded only when kernel BTF exposes `kfree_skb` reason, Linux >= 5.17) | `sensors/skb.rs` |
| `tcp_sendmsg` | `fexit` | `tcp_sendmsg` | optional (`tcp_sendmsg`) | `sensors/tcp.rs` |
| `tcp_v4_connect` | `fexit` | `tcp_v4_connect` | optional (`tcp_v4_`) | `sensors/tcp.rs` |
| `tcp_v6_connect` | `fexit` | `tcp_v6_connect` | optional (`tcp_v6_`) | `sensors/tcp.rs` |
| `tcp_conn_req` | `fentry` | `tcp_conn_request` | optional (`tcp_conn_`) | `sensors/listen.rs` |
| `tcp_v4_syn_recv` | `fexit` | `tcp_v4_syn_recv_sock` | optional (`tcp_v4_`) | `sensors/listen.rs` |
| `tcp_v6_syn_recv` | `fexit` | `tcp_v6_syn_recv_sock` | optional (`tcp_v6_`) | `sensors/listen.rs` |
| `udp_sendmsg` | `fentry` | `udp_sendmsg` | optional (`udp_`) | `sensors/udp.rs` |
| `udp_v6_sendmsg` | `fentry` | `udpv6_sendmsg` | optional (`udp_`) | `sensors/udp.rs` |
| `udp_recv` | `fentry` | `skb_consume_udp` | optional (`udp_`) | `sensors/udp.rs` |

Every program name fits within the kernel's 15-character limit (`BPF_OBJ_NAME_LEN - 1`), so names reported by `bpftool` match the ELF symbol names without truncation. `udp_v6_sendmsg` uses the `udp_` prefix so it belongs to the optional UDP group while attaching to `udpv6_sendmsg`.

`agent.OptionalPrefixes` lists all five trampoline prefixes: `udp_`, `tcp_v4_`, `tcp_v6_`, `tcp_sendmsg`, and `tcp_conn_`. Every non-`tp_btf` program matches one of those prefixes. When an optional program fails to attach as unsupported (`ebpf.ErrNotSupported`, `EOPNOTSUPP`, or kernel-internal `ENOTSUPP` 524), the loader closes it and records its name in `Objects.Skipped`. Any other attach error, or any failure of a required `tp_btf` program, rolls back the whole load. Programs are attached in sorted name order via `link.AttachTracing`.

On kernels whose `kfree_skb` tracepoint lacks a `reason` parameter (such as Linux 5.15), userspace deletes `skb_drop` from the `CollectionSpec` before calling `ebpf.NewCollection`, so the verifier never sees it and `Objects.SkbDropReasonActive` stays `false`.

The separate gate object `internal/bpfobj/receptord-gate.bpf.o` (built with Cargo feature `gate` and used only by `internal/gate` tests) contains `gate_set_state` (`tp_btf/inet_sock_set_state`), `gate_tcp_sendmsg` (`fexit/tcp_sendmsg`), and `gate_udp_sendmsg` (`fentry/udp_sendmsg`), along with maps `GATE_OBS` (array of 3 `GateObservation` entries) and `GATE_TARGET` (array of 1 `u32`).

## Maps

All maps are declared in `bpf/receptord-ebpf/src/maps.rs` using `#[btf_map]`. Before loading, `abi.CheckMapSizes` verifies every map's type and key/value sizes against the Go ABI structs.

| Map | Type | Key | Value | Capacity | Usage |
| --- | --- | --- | --- | --- | --- |
| `FLOW_STATS_0`, `FLOW_STATS_1` | `LRU_PERCPU_HASH` | `FlowKey` (32 B) | `FlowMetrics` (72 B) | 32,768 each in ELF; resized before load to the memory budget | Double-buffered per-window flow aggregation. |
| `FLOW_EPOCH` | `ARRAY` | `u32` | `u32` | 1 | Active epoch index (`0` or `1`), written only by userspace. |
| `SOCK_CTX` | `SK_STORAGE` (`BPF_F_NO_PREALLOC`, `max_entries` 0) | `i32` (4 B) | `SockCtx` (64 B) | one per tracked socket | Per-socket direction decision, flow key, snapshots, and edge flags. |
| `PRECURSOR_EVENTS` | `RINGBUF` | | `PrecursorEvent` (48 B) records | 512 KiB | Discrete anomaly precursor events pushed to userspace. |
| `PRECURSOR_RATELIMIT` | `PERCPU_ARRAY` | `u32` | `RateLimitState` (16 B) | 1 | Per-CPU token bucket applied by `emit_event` before `RingBuf::reserve`. |
| `DROP_REASON_FILTER` | `HASH` | `u32` | `u8` | 512 | Populated by userspace from kernel BTF (`enum skb_drop_reason`, excluding benign denylist and sentinel entries) before `skb_drop` attaches. |
| `RECEPTOR_TELEMETRY` | `PERCPU_ARRAY` | `u32` | `ReceptorCounters` (32 B) | 1 | Per-CPU self-health drop, filter, miss, and rate-limit counters. |

`RECEPTOR_CONFIG` is a `.rodata` global of type `ReceptorConfig` (232 B), rewritten by userspace before load and frozen so the verifier treats its fields as constants. `bpftool map show` displays it as a `.rodata` array rather than under the name `RECEPTOR_CONFIG`, so scripts do not match it by name.

Because the kernel truncates map names to 15 characters, `bpftool` shows names such as `PRECURSOR_EVENT`, `PRECURSOR_RATEL`, `DROP_REASON_FIL`, and `RECEPTOR_TELEME`; test and operational scripts match maps by prefix accordingly.

## Map and event structs

### FlowKey (32 B)

| Offset | Field | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `cgroup_id` | `u64` | Socket owner's cgroup v2 kernfs ID; `0` = node scope. |
| 8 | `remote_ip` | `[u8; 16]` | IPv6, or IPv4-mapped `::ffff:a.b.c.d`. |
| 24 | `remote_port` | `u16` | Host byte order; `0` for `INGRESS`. |
| 26 | `local_port` | `u16` | Service port for `INGRESS`; `0` for `EGRESS`. |
| 28 | `protocol` | `u8` | `6` = TCP, `17` = UDP. |
| 29 | `direction` | `u8` | `1` = `INGRESS`, `2` = `EGRESS`. |
| 30 | `family` | `u8` | `2` = `AF_INET`, `10` = `AF_INET6`, after IPv4-mapped normalization. |
| 31 | `_pad` | `u8` | `0`. |

### FlowMetrics (72 B)

| Offset | Field | Type |
| --- | --- | --- |
| 0 | `tx_bytes` | `u64` |
| 8 | `rx_bytes` | `u64` |
| 16 | `tx_packets` | `u64` |
| 24 | `rx_packets` | `u64` |
| 32 | `srtt_sum_us` | `u64` |
| 40 | `srtt_min_us` | `u32` |
| 44 | `srtt_max_us` | `u32` |
| 48 | `srtt_samples` | `u32` |
| 52 | `retransmits` | `u32` |
| 56 | `connect_attempts` | `u32` |
| 60 | `connect_successes` | `u32` |
| 64 | `connect_failures` | `u32` |
| 68 | `active_closes` | `u32` |

### SockCtx (64 B)

| Offset | Field | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `key` | `FlowKey` | Direction-resolved key. For UDP, remote fields are replaced per datagram. |
| 32 | `last_bytes_acked` | `u64` | TCP snapshot for `tx_bytes`. |
| 40 | `last_bytes_received` | `u64` | TCP snapshot for `rx_bytes`. |
| 48 | `last_segs_out` | `u32` | TCP snapshot for `tx_packets`. |
| 52 | `last_segs_in` | `u32` | TCP snapshot for `rx_packets`. |
| 56 | `flags` | `u32` | Bitmask defined below. |
| 60 | `_pad` | `u32` | `0`. |

`SockCtx.flags` bit definitions:

| Bit | Name (Rust / Go) | Meaning |
| --- | --- | --- |
| 1 | `ATTEMPT_RECORDED` / `SockCtxAttemptRecorded` | Connect attempt was counted at `CLOSE -> SYN_SENT` (prevents double counting with synchronous `fexit` hooks). |
| 2 | `ZW_LOCAL_ACTIVE` / `SockCtxZWLocalActive` | A `ZERO_WINDOW_LOCAL` edge was emitted in `tcp_probe` and has not re-armed (`rcv_wnd > 0`) yet. |
| 4 | `ZW_REMOTE_ACTIVE` / `SockCtxZWRemoteActive` | A `ZERO_WINDOW_REMOTE` edge was emitted in `tcp_probe` and has not re-armed (`snd_wnd > 0`) yet. |
| 8 | `DIRECTION_SET` / `SockCtxDirectionSet` | `key` and counter snapshots are initialized. A freshly created `SK_STORAGE` entry is zeroed, so this bit distinguishes new entries from initialized ones. |

> **Differs from SRS:** SRS §5.2 lists bits 0 to 2 only. `DIRECTION_SET` (bit 3, value `8`) is an implementation addition to detect freshly allocated zeroed `SOCK_CTX` entries.

### PrecursorEvent (48 B)

| Offset | Field | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `ktime_ns` | `u64` | `bpf_ktime_get_ns()`. |
| 8 | `cgroup_id` | `u64` | Socket owner's cgroup ID; `0` without a socket. |
| 16 | `remote_ip` | `[u8; 16]` | Peer IPv6 or IPv4-mapped IPv4 address (all zeros when unavailable). |
| 32 | `remote_port` | `u16` | Actual peer port (host byte order). |
| 34 | `local_port` | `u16` | Actual local port (host byte order). |
| 36 | `reason_code` | `u32` | Positive errno for connect failures (`0` if app-aborted), `enum skb_drop_reason` code for `SKB_DROP`, `1` (accept queue) or `2` (SYN queue) for `LISTEN_OVERFLOW`, or `0` for zero-window events. |
| 40 | `protocol` | `u8` | `6` = TCP, `17` = UDP, `0` = unspecified. |
| 41 | `direction` | `u8` | `1` = `INGRESS`, `2` = `EGRESS`, `0` = unspecified. |
| 42 | `signal_kind` | `u8` | `1` `ZeroWinLocal`, `2` `ZeroWinRemote`, `3` `SkbDrop`, `4` `ListenOverflow`, `5` `ConnectFailure`. |
| 43 | `family` | `u8` | `2` = `AF_INET`, `10` = `AF_INET6`, `0` = unspecified. |
| 44 | `_pad` | `u32` | `0`. |

### RateLimitState (16 B)

`PRECURSOR_RATELIMIT` stores one `RateLimitState` per CPU to enforce the precursor event token bucket before reserving space in `PRECURSOR_EVENTS`.

| Offset | Field | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `last_refill_ns` | `u64` | `bpf_ktime_get_ns()` timestamp of the last token refill (`0` before first event). |
| 8 | `tokens` | `u32` | Available tokens remaining in this CPU's bucket. |
| 12 | `_pad` | `u32` | `0`. |

### ReceptorCounters (32 B)

`RECEPTOR_TELEMETRY` stores one `ReceptorCounters` per CPU; `Harvester.Counters` sums each field across all CPUs.

| Offset | Field | Type | Incremented when |
| --- | --- | --- | --- |
| 0 | `ringbuf_dropped` | `u64` | `PRECURSOR_EVENTS.reserve` fails in `emit_event`. |
| 8 | `skb_events_filtered` | `u64` | `skb_drop` discards a drop reason absent from `DROP_REASON_FILTER`. |
| 16 | `sock_ctx_misses` | `u64` | `bpf_sk_storage_get` with `BPF_SK_STORAGE_GET_F_CREATE` fails. |
| 24 | `precursor_ratelimited` | `u64` | `emit_event` suppresses an event because the per-CPU token bucket is empty. |

## Offset injection and gate structs (`layout.rs`, `internal/abi/layout.go`)

### FieldLoc (8 B)

| Offset | Field | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `offset` | `u32` | Byte offset from the root type (or the byte holding the first bit for a bitfield). |
| 4 | `bit_shift` | `u8` | Bit position inside that byte (little-endian); `0` if not a bitfield. |
| 5 | `bit_size` | `u8` | `0` = not a bitfield; `1..8` = bitfield width, never straddling a byte. |
| 6 | `size` | `u8` | `1`, `2`, `4`, `8`, or `16` for a non-bitfield; `1` for a bitfield. |
| 7 | `present` | `u8` | `1` = resolved. |

### KernelLayout (224 B, 28 FieldLoc entries)

| # | Offset | Field (Rust) | Root type | Member path | Read by |
| --- | --- | --- | --- | --- | --- |
| 1 | 0 | `sk_family` | `sock` | `__sk_common.skc_family` | TCP, UDP, listen, `skb_drop` |
| 2 | 8 | `sk_state` | `sock` | `__sk_common.skc_state` | `tcp_sendmsg` (skips `TCP_CLOSE` and `TCP_LISTEN`) |
| 3 | 16 | `sk_num` | `sock` | `__sk_common.skc_num` | `INGRESS` keys, precursor `local_port` |
| 4 | 24 | `sk_dport` | `sock` | `__sk_common.skc_dport` | `EGRESS` keys, UDP connected peer, `skb_drop`, precursors |
| 5 | 32 | `sk_daddr` | `sock` | `__sk_common.skc_daddr` | IPv4 peer |
| 6 | 40 | `sk_v6_daddr` | `sock` | `__sk_common.skc_v6_daddr` | IPv6 peer |
| 7 | 48 | `sk_cgroup` | `sock` | `sk_cgrp_data.cgroup` | Owner cgroup lookup |
| 8 | 56 | `sk_userlocks` | `sock` | `sk_userlocks` | Direction classification (rule 2) |
| 9 | 64 | `sk_err` | `sock` | `sk_err` | `tcp_set_state` connect-failure `reason_code` |
| 10 | 72 | `sk_ack_backlog` | `sock` | `sk_ack_backlog` | `tcp_conn_req`, `tcp_v4_syn_recv`, `tcp_v6_syn_recv` |
| 11 | 80 | `sk_max_ack_backlog` | `sock` | `sk_max_ack_backlog` | `tcp_conn_req`, `tcp_v4_syn_recv`, `tcp_v6_syn_recv` |
| 12 | 88 | `sk_protocol` | `sock` | `sk_protocol` | TCP/UDP protocol filter, `skb_drop` |
| 13 | 96 | `cgroup_kn` | `cgroup` | `kn` | Owner cgroup lookup |
| 14 | 104 | `kn_id` | `kernfs_node` | `id` | Owner cgroup lookup |
| 15 | 112 | `tp_srtt_us` | `tcp_sock` | `srtt_us` | `tcp_probe` RTT sampling |
| 16 | 120 | `tp_snd_wnd` | `tcp_sock` | `snd_wnd` | `tcp_probe` remote zero-window detection |
| 17 | 128 | `tp_rcv_wnd` | `tcp_sock` | `rcv_wnd` | `tcp_probe` local zero-window detection |
| 18 | 136 | `tp_bytes_acked` | `tcp_sock` | `bytes_acked` | `tx_bytes` snapshots |
| 19 | 144 | `tp_bytes_received` | `tcp_sock` | `bytes_received` | `rx_bytes` snapshots |
| 20 | 152 | `tp_segs_in` | `tcp_sock` | `segs_in` | `rx_packets` snapshots |
| 21 | 160 | `tp_segs_out` | `tcp_sock` | `segs_out` | `tx_packets` snapshots |
| 22 | 168 | `icsk_accept_qlen` | `inet_connection_sock` | `icsk_accept_queue.qlen` | `tcp_conn_req` SYN-queue capacity check |
| 23 | 176 | `msg_name` | `msghdr` | `msg_name` | UDP send destination |
| 24 | 184 | `msg_namelen` | `msghdr` | `msg_namelen` | UDP send destination |
| 25 | 192 | `skb_head` | `sk_buff` | `head` | UDP receive, listen overflow, `skb_drop` header parse |
| 26 | 200 | `skb_network_header` | `sk_buff` | `network_header` | UDP receive, listen overflow, `skb_drop` header parse |
| 27 | 208 | `skb_transport_header` | `sk_buff` | `transport_header` | UDP receive, listen overflow, `skb_drop` header parse |
| 28 | 216 | `skb_sk` | `sk_buff` | `sk` | `skb_drop` owning socket lookup |

Go field names use CamelCase (`SkFamily`, ..., `KnID`, `SkbSk`). Every field must resolve from the running kernel's BTF or `receptord` refuses to start. Measured offsets per kernel are listed in [docs/phase0-gate.md](../../phase0-gate.md).

### ReceptorConfig (232 B)

Userspace writes `ReceptorConfig` into the `.rodata` global `RECEPTOR_CONFIG` before loading the BPF collection.

| Offset | Field (Rust / Go) | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `layout` / `Layout` | `KernelLayout` (224 B) | Resolved BTF locations for all 28 kernel struct fields. |
| 224 | `ratelimit_rate_per_sec` / `RatelimitRatePerSec` | `u32` | Per-CPU precursor refill rate per second. `0` selects the default (`2000`); `0xffffffff` (`RatelimitDisabled`) disables rate limiting. |
| 228 | `ratelimit_burst` / `RatelimitBurst` | `u32` | Per-CPU precursor token-bucket burst size. `0` selects the default (`256`). |

### GateObservation (64 B)

Used only by the `gate` BPF object (`internal/gate` privileged tests) to return probed socket fields to Go for assertion.

| Offset | Field (Rust / Go) | Type | Meaning |
| --- | --- | --- | --- |
| 0 | `cgroup_id` / `CgroupID` | `u64` | Socket owner's cgroup v2 ID. |
| 8 | `bytes_acked` / `BytesAcked` | `u64` | `tcp_sock.bytes_acked`. |
| 16 | `daddr6` / `Daddr6` | `[u8; 16]` | `sock_common.skc_v6_daddr`. |
| 32 | `daddr4` / `Daddr4` | `u32` | `sock_common.skc_daddr` (network byte order). |
| 36 | `srtt_us` / `SrttUs` | `u32` | `tcp_sock.srtt_us >> 3`. |
| 40 | `segs_out` / `SegsOut` | `u32` | `tcp_sock.segs_out`. |
| 44 | `snd_wnd` / `SndWnd` | `u32` | `tcp_sock.snd_wnd`. |
| 48 | `rcv_wnd` / `RcvWnd` | `u32` | `tcp_sock.rcv_wnd`. |
| 52 | `family` / `Family` | `u16` | `sock_common.skc_family`. |
| 54 | `num` / `Num` | `u16` | `sock_common.skc_num` (host byte order). |
| 56 | `dport` / `Dport` | `u16` | `sock_common.skc_dport` (host byte order). |
| 58 | `userlocks` / `Userlocks` | `u8` | `sock.sk_userlocks`. |
| 59 | `hits` / `Hits` | `u8` | Saturating invocation count. |
| 60 | `_pad` / `Pad` | `u32` | `0`. |
