package abi

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/ardikabs/projectautonoma/internal/bpfobj"
)

func embeddedSpecs(t *testing.T) map[string]*ebpf.CollectionSpec {
	t.Helper()
	specs := make(map[string]*ebpf.CollectionSpec)
	for name, obj := range map[string][]byte{"receptord": bpfobj.Receptord(), "gate": bpfobj.Gate()} {
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		specs[name] = spec
	}
	return specs
}

func gateSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec := embeddedSpecs(t)["gate"]
	if len(spec.Programs) == 0 {
		t.Fatal("gate object has no programs")
	}
	return spec
}

// firstProgram returns the name of the gate object's alphabetically first
// program, so failures are reproducible.
func firstProgram(spec *ebpf.CollectionSpec) string {
	return slices.Sorted(maps.Keys(spec.Programs))[0]
}

func TestCheckMapSizesAcceptsEmbedded(t *testing.T) {
	for name, spec := range embeddedSpecs(t) {
		if err := CheckMapSizes(spec); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckMapSizesNamesMismatchedMap(t *testing.T) {
	spec := embeddedSpecs(t)["receptord"]
	spec.Maps["SOCK_CTX"].ValueSize = 60

	err := CheckMapSizes(spec)
	if err == nil {
		t.Fatal("CheckMapSizes accepted a 60-byte SOCK_CTX value")
	}
	for _, want := range []string{"SOCK_CTX", "60", "64"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestCheckMapSizesRejectsMissingMap(t *testing.T) {
	spec := embeddedSpecs(t)["receptord"]
	delete(spec.Maps, "FLOW_EPOCH")

	err := CheckMapSizes(spec)
	if err == nil || !strings.Contains(err.Error(), "FLOW_EPOCH") {
		t.Fatalf("CheckMapSizes() = %v, want an error naming FLOW_EPOCH", err)
	}
}

// The gate object's own maps (GATE_OBS, GATE_TARGET) are not part of §5.1;
// whatever their shape, they must not fail the check.
func TestCheckMapSizesIgnoresGateMaps(t *testing.T) {
	spec := gateSpec(t).Copy()
	var gate []string
	for name := range spec.Maps {
		if strings.HasPrefix(name, "GATE_") {
			gate = append(gate, name)
		}
	}
	if len(gate) == 0 {
		t.Fatalf("gate object has no GATE_ maps; have %v", slices.Sorted(maps.Keys(spec.Maps)))
	}
	spec.Maps["GATE_EXTRA"] = &ebpf.MapSpec{Name: "GATE_EXTRA", Type: ebpf.Hash, KeySize: 3, ValueSize: 5, MaxEntries: 1}
	for _, name := range gate {
		spec.Maps[name].KeySize, spec.Maps[name].ValueSize = 7, 9
	}

	if err := CheckMapSizes(spec); err != nil {
		t.Errorf("CheckMapSizes rejected GATE_ maps: %v", err)
	}
}

func TestCheckWhitelistAcceptsEmbedded(t *testing.T) {
	for name, spec := range embeddedSpecs(t) {
		if err := CheckWhitelist(spec); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// forbiddenHelperCases pins every helper CheckWhitelist must reject: the
// NFR-1 helpers that can change kernel or application behaviour, and the NFR-5
// helpers whose cgroup answer is the interrupted thread's in softirq. The IDs
// are the UAPI numbers (include/uapi/linux/bpf.h), so a wrong constant in
// check.go cannot hide behind the same wrong constant here.
var forbiddenHelperCases = []struct {
	fn   asm.BuiltinFunc
	id   int32
	name string
}{
	{asm.FnOverrideReturn, 58, "bpf_override_return"},
	{asm.FnSendSignal, 109, "bpf_send_signal"},
	{asm.FnSendSignalThread, 117, "bpf_send_signal_thread"},
	{asm.FnProbeWriteUser, 36, "bpf_probe_write_user"},
	{asm.FnSetsockopt, 49, "bpf_setsockopt"},
	{asm.FnSockOpsCbFlagsSet, 59, "bpf_sock_ops_cb_flags_set"},
	{asm.FnGetCurrentCgroupId, 80, "bpf_get_current_cgroup_id"},
	{asm.FnGetCurrentAncestorCgroupId, 123, "bpf_get_current_ancestor_cgroup_id"},
	{asm.FnSkbCgroupId, 79, "bpf_skb_cgroup_id"},
	{asm.FnSkbAncestorCgroupId, 83, "bpf_skb_ancestor_cgroup_id"},
}

func TestForbiddenHelperCasesCoverEveryForbiddenHelper(t *testing.T) {
	if len(forbiddenHelperCases) != len(forbiddenHelpers) {
		t.Errorf("forbiddenHelperCases has %d entries, forbiddenHelpers has %d: keep them in step",
			len(forbiddenHelperCases), len(forbiddenHelpers))
	}
	for _, c := range forbiddenHelperCases {
		if int32(c.fn) != c.id {
			t.Errorf("%s: asm constant is %d, UAPI id is %d", c.name, int32(c.fn), c.id)
		}
		if got := forbiddenHelpers[c.fn]; got != c.name {
			t.Errorf("forbiddenHelpers[%d] = %q, want %q", c.id, got, c.name)
		}
	}
}

func TestCheckWhitelistRejectsForbiddenHelper(t *testing.T) {
	for _, c := range forbiddenHelperCases {
		t.Run(c.name, func(t *testing.T) {
			spec := gateSpec(t).Copy()
			name := firstProgram(spec)
			prog := spec.Programs[name]
			prog.Instructions = append(slices.Clone(prog.Instructions), c.fn.Call())

			err := CheckWhitelist(spec)
			if err == nil {
				t.Fatalf("CheckWhitelist accepted a %s call", c.name)
			}
			for _, want := range []string{name, c.name} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

func TestCheckWhitelistRejectsKfuncCall(t *testing.T) {
	spec := gateSpec(t).Copy()
	name := firstProgram(spec)
	prog := spec.Programs[name]
	kfunc := asm.Instruction{OpCode: asm.Call.Op(asm.ImmSource), Src: asm.PseudoKfuncCall}.WithReference("bpf_task_acquire")
	prog.Instructions = append(slices.Clone(prog.Instructions), kfunc)

	err := CheckWhitelist(spec)
	if err == nil {
		t.Fatal("CheckWhitelist accepted a kfunc call")
	}
	for _, want := range []string{name, "kfunc", "bpf_task_acquire"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestCheckWhitelistRejectsXDP(t *testing.T) {
	spec := gateSpec(t).Copy()
	name := firstProgram(spec)
	spec.Programs[name].Type = ebpf.XDP

	err := CheckWhitelist(spec)
	if err == nil {
		t.Fatal("CheckWhitelist accepted an XDP program")
	}
	if !strings.Contains(err.Error(), name) {
		t.Errorf("error %q does not name program %q", err, name)
	}
}

func TestCheckWhitelistRejectsTracingAttachTypes(t *testing.T) {
	for _, at := range []ebpf.AttachType{ebpf.AttachModifyReturn, ebpf.AttachTraceIter} {
		t.Run(at.String(), func(t *testing.T) {
			spec := gateSpec(t).Copy()
			name := firstProgram(spec)
			spec.Programs[name].AttachType = at

			err := CheckWhitelist(spec)
			if err == nil {
				t.Fatalf("CheckWhitelist accepted a Tracing program with attach type %s", at)
			}
			for _, want := range []string{name, at.String()} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}
