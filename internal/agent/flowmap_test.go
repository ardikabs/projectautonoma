package agent

import (
	"testing"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfload"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
)

// SRS NFR-4: effective = min(capacity, floor(budget / (2 × 72 B × nCPU))),
// floored at MinFlowMapEntries.
func TestFlowMapEntries(t *testing.T) {
	const capacity = 32768
	for _, tc := range []struct {
		name        string
		budget      uint64
		cpus        int
		want        uint32
		wantFloored bool
	}{
		{"1 CPU", DefaultFlowMapMemBudget, 1, 32768, false},     // 932,067 by budget
		{"6 CPUs", DefaultFlowMapMemBudget, 6, 32768, false},    // 155,344
		{"27 CPUs", DefaultFlowMapMemBudget, 27, 32768, false},  // 34,521
		{"28 CPUs", DefaultFlowMapMemBudget, 28, 32768, false},  // 33,288: still full capacity
		{"29 CPUs", DefaultFlowMapMemBudget, 29, 32140, false},  // the first count below full capacity
		{"128 CPUs", DefaultFlowMapMemBudget, 128, 7281, false}, // 134217728 / 18432
		{"exact", 2048 * 144 * 4, 4, 2048, false},
		{"one byte short", 2048*144*4 - 1, 4, 2047, false},
		{"floor", 1 << 20, 128, MinFlowMapEntries, true}, // 56 by budget
		{"at the floor", MinFlowMapEntries * 144 * 8, 8, MinFlowMapEntries, false},
		{"zero CPUs is taken as one", DefaultFlowMapMemBudget, 0, 32768, false},
	} {
		got, floored := flowMapEntries(capacity, tc.budget, tc.cpus)
		if got != tc.want || floored != tc.wantFloored {
			t.Errorf("%s: flowMapEntries(%d, %d, %d) = %d, %v; want %d, %v",
				tc.name, capacity, tc.budget, tc.cpus, got, floored, tc.want, tc.wantFloored)
		}
	}
	// The floor never raises the ELF capacity.
	if got, _ := flowMapEntries(512, 1, 1); got != 512 {
		t.Errorf("flowMapEntries(512, 1, 1) = %d, want the capacity 512", got)
	}
}

// sizeFlowMaps sets both epoch maps of the production spec, and the spec
// still passes the loader's checks.
func TestSizeFlowMaps(t *testing.T) {
	spec, err := bpfload.ParseSpec(bpfobj.Receptord())
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Maps["FLOW_STATS_0"].MaxEntries; got != 32768 {
		t.Fatalf("ELF FLOW_STATS_0 max_entries = %d, want 32768", got)
	}
	got, err := sizeFlowMaps(spec, 3000*144*2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.Entries != 3000 || got.Capacity != 32768 || got.Floored {
		t.Errorf("sizeFlowMaps = %+v, want 3000 of 32768, not floored", got)
	}
	for _, name := range flowMapNames {
		if n := spec.Maps[name].MaxEntries; n != 3000 {
			t.Errorf("%s max_entries = %d, want 3000", name, n)
		}
	}
	if err := abi.CheckMapSizes(spec); err != nil {
		t.Errorf("the resized spec fails the loader's map check: %v", err)
	}
}
