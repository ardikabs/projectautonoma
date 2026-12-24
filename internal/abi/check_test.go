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

func TestCheckWhitelistRejectsForbiddenHelper(t *testing.T) {
	spec := gateSpec(t).Copy()
	name := firstProgram(spec)
	prog := spec.Programs[name]
	prog.Instructions = append(slices.Clone(prog.Instructions), asm.FnSetsockopt.Call())

	err := CheckWhitelist(spec)
	if err == nil {
		t.Fatal("CheckWhitelist accepted a bpf_setsockopt call")
	}
	for _, want := range []string{name, "setsockopt"} {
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
