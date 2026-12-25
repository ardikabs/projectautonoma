package abi

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// mapShape is what a §5.1 map must look like in the ELF.
type mapShape struct {
	name      string
	typ       ebpf.MapType
	keySize   uint32
	valueSize uint32
	// ring buffers have no key/value; their size is MaxEntries in bytes.
	ringBytes uint32
}

func size[T any]() uint32 {
	var v T
	return uint32(unsafe.Sizeof(v))
}

// mapInventory is docs/SRS.md §5.1, with sizes taken from the Go mirror types
// so the ELF is checked against what userspace will read and write.
var mapInventory = []mapShape{
	{name: "FLOW_STATS_0", typ: ebpf.LRUCPUHash, keySize: size[FlowKey](), valueSize: size[FlowMetrics]()},
	{name: "FLOW_STATS_1", typ: ebpf.LRUCPUHash, keySize: size[FlowKey](), valueSize: size[FlowMetrics]()},
	{name: "FLOW_EPOCH", typ: ebpf.Array, keySize: 4, valueSize: 4},
	{name: "SOCK_CTX", typ: ebpf.SkStorage, keySize: 4, valueSize: size[SockCtx]()},
	{name: "PRECURSOR_EVENTS", typ: ebpf.RingBuf, ringBytes: 512 * 1024},
	{name: "PRECURSOR_RATELIMIT", typ: ebpf.PerCPUArray, keySize: 4, valueSize: size[RateLimitState]()},
	{name: "DROP_REASON_FILTER", typ: ebpf.Hash, keySize: 4, valueSize: 1},
	{name: "RECEPTOR_TELEMETRY", typ: ebpf.PerCPUArray, keySize: 4, valueSize: size[ReceptorCounters]()},
}

// CheckMapSizes verifies that spec declares every map of docs/SRS.md §5.1
// with the expected type and key/value sizes (for PRECURSOR_EVENTS, the
// expected byte size). It runs before anything reaches the kernel, so an ABI
// drift between the BPF object and this package stops the load with an error
// naming the map. Maps outside the inventory are ignored: the .rodata
// sections and the gate object's GATE_-prefixed maps (GATE_OBS, GATE_TARGET),
// which are test instrumentation, not part of §5.1.
func CheckMapSizes(spec *ebpf.CollectionSpec) error {
	var errs []error
	for _, want := range mapInventory {
		m, ok := spec.Maps[want.name]
		if !ok {
			errs = append(errs, fmt.Errorf("map %s: missing from the BPF object", want.name))
			continue
		}
		if m.Type != want.typ {
			errs = append(errs, fmt.Errorf("map %s: type %s, want %s", want.name, m.Type, want.typ))
			continue
		}
		if want.typ == ebpf.RingBuf {
			if m.MaxEntries != want.ringBytes {
				errs = append(errs, fmt.Errorf("map %s: size %d bytes, want %d", want.name, m.MaxEntries, want.ringBytes))
			}
			continue
		}
		if m.KeySize != want.keySize {
			errs = append(errs, fmt.Errorf("map %s: key size %d, want %d", want.name, m.KeySize, want.keySize))
		}
		if m.ValueSize != want.valueSize {
			errs = append(errs, fmt.Errorf("map %s: value size %d, want %d", want.name, m.ValueSize, want.valueSize))
		}
	}
	return errors.Join(errs...)
}

// forbiddenHelpers are the helpers receptord must not call: the ones that
// could alter kernel or application behaviour, because receptord is passive
// (docs/SRS.md §2.2, NFR-1), and the cgroup-id helpers, which answer for the
// interrupted thread in softirq. NFR-5 requires ownership to come from the
// socket (sk->sk_cgrp_data.cgroup->kn->id) in every hook.
var forbiddenHelpers = map[asm.BuiltinFunc]string{
	asm.FnOverrideReturn:             "bpf_override_return",
	asm.FnSendSignal:                 "bpf_send_signal",
	asm.FnSendSignalThread:           "bpf_send_signal_thread",
	asm.FnProbeWriteUser:             "bpf_probe_write_user",
	asm.FnSetsockopt:                 "bpf_setsockopt",
	asm.FnSockOpsCbFlagsSet:          "bpf_sock_ops_cb_flags_set",
	asm.FnGetCurrentCgroupId:         "bpf_get_current_cgroup_id",
	asm.FnGetCurrentAncestorCgroupId: "bpf_get_current_ancestor_cgroup_id",
	asm.FnSkbCgroupId:                "bpf_skb_cgroup_id",
	asm.FnSkbAncestorCgroupId:        "bpf_skb_ancestor_cgroup_id",
}

// tracingAttachTypes are the Tracing attach types receptord may use: fentry,
// fexit and tp_btf. Others are excluded on purpose: fmod_ret
// (AttachModifyReturn) can rewrite kernel return values, and iterators are
// not passive hooks.
var tracingAttachTypes = map[ebpf.AttachType]bool{
	ebpf.AttachTraceFEntry: true,
	ebpf.AttachTraceFExit:  true,
	ebpf.AttachTraceRawTp:  true,
}

// CheckWhitelist rejects any program that is not a tracepoint program or a
// tracing program attached as fentry, fexit or tp_btf, any program that calls
// a forbidden helper, and any program that calls a kfunc (kfuncs carry no
// stability guarantee and the helper list does not cover them). Errors name
// the program and the offending type, attach type, helper or kfunc.
func CheckWhitelist(spec *ebpf.CollectionSpec) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		prog := spec.Programs[name]
		switch {
		case prog.Type == ebpf.TracePoint:
		case prog.Type == ebpf.Tracing:
			if !tracingAttachTypes[prog.AttachType] {
				errs = append(errs, fmt.Errorf("program %s: tracing attach type %s not allowed (only fentry, fexit and tp_btf)", name, prog.AttachType))
			}
		default:
			errs = append(errs, fmt.Errorf("program %s: type %s not allowed (only Tracing and TracePoint)", name, prog.Type))
		}
		for _, ins := range prog.Instructions {
			switch {
			case ins.IsKfuncCall():
				errs = append(errs, fmt.Errorf("program %s: calls kfunc %q (kfuncs are not allowed)", name, ins.Reference()))
			case ins.IsBuiltinCall():
				fn := asm.BuiltinFunc(ins.Constant)
				if helper, bad := forbiddenHelpers[fn]; bad {
					errs = append(errs, fmt.Errorf("program %s: calls forbidden helper %s (%d)", name, helper, fn))
				}
			}
		}
	}
	return errors.Join(errs...)
}
