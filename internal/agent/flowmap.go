package agent

import (
	"fmt"
	"unsafe"

	"github.com/cilium/ebpf"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

// Flow map sizing (SRS NFR-4).
const (
	// DefaultFlowMapMemBudget is the default memory budget of the two epoch
	// flow maps together.
	DefaultFlowMapMemBudget = 128 << 20
	// MinFlowMapEntries is the least capacity a budget is allowed to size
	// the flow maps to; below it a window would overflow on any busy node.
	MinFlowMapEntries = 1024
)

// flowMapNames are the two epoch maps, sized alike.
var flowMapNames = [2]string{"FLOW_STATS_0", "FLOW_STATS_1"}

// flowEntryBytes is the per-CPU value memory of one entry across both epoch
// maps: 2 × sizeof(FlowMetrics) (72 B).
const flowEntryBytes = 2 * uint64(unsafe.Sizeof(abi.FlowMetrics{}))

// flowMapEntries is the SRS NFR-4 effective per-epoch capacity:
// min(capacity, floor(budget / (2 × 72 B × cpus))). A result below
// MinFlowMapEntries is raised to it (never above capacity), and floored
// reports that the floor overrode the budget. cpus below 1 counts as 1.
func flowMapEntries(capacity uint32, budget uint64, cpus int) (entries uint32, floored bool) {
	n := uint64(max(cpus, 1))
	byBudget := budget / (flowEntryBytes * n)
	if byBudget >= uint64(capacity) {
		return capacity, false
	}
	entries = uint32(byBudget)
	if floor := min(uint32(MinFlowMapEntries), capacity); entries < floor {
		return floor, true
	}
	return entries, false
}

// flowMapSize is what sizeFlowMaps decided.
type flowMapSize struct {
	Entries  uint32 // effective per-epoch capacity, set on both maps
	Capacity uint32 // the object's own max_entries
	Budget   uint64
	CPUs     int
	Floored  bool // MinFlowMapEntries overrode the budget
}

// sizeFlowMaps sets max_entries of both epoch flow maps in spec to the NFR-4
// effective capacity for budget bytes on cpus possible CPUs. The object's
// own max_entries is the upper bound (flow_map_capacity). Only max_entries
// changes, so the spec still passes abi.CheckMapSizes.
func sizeFlowMaps(spec *ebpf.CollectionSpec, budget uint64, cpus int) (flowMapSize, error) {
	var capacity uint32
	for _, name := range flowMapNames {
		m, ok := spec.Maps[name]
		if !ok {
			return flowMapSize{}, fmt.Errorf("BPF object has no %s map", name)
		}
		if capacity == 0 || m.MaxEntries < capacity {
			capacity = m.MaxEntries
		}
	}
	entries, floored := flowMapEntries(capacity, budget, cpus)
	for _, name := range flowMapNames {
		spec.Maps[name].MaxEntries = entries
	}
	return flowMapSize{Entries: entries, Capacity: capacity, Budget: budget, CPUs: cpus, Floored: floored}, nil
}
