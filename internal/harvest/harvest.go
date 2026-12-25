// Package harvest drains the per-window flow maps and the precursor event
// ring buffer of a loaded receptord BPF object into Go values.
//
// Harvester implements the epoch protocol of docs/SRS.md 5.3: the kernel
// aggregates into FLOW_STATS_<FLOW_EPOCH[0]>; each Harvest flips the epoch,
// then empties the map the kernel just left, so BPF never waits on userspace
// and no per-flow state is read while it is being written.
package harvest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

// drainChunk is the most keys one BatchLookupAndDelete call takes. It bounds
// the time one syscall holds a hash bucket lock and the size of the buffers.
const drainChunk = 256

// maxIterateRounds bounds how often the iterate fallback restarts after the
// map changed under it.
const maxIterateRounds = 4

// Flow is one drained flow: its key and its metrics reduced across CPUs.
type Flow struct {
	Key     abi.FlowKey
	Metrics abi.FlowMetrics
}

// Window is the time span a Harvest covers, in CLOCK_MONOTONIC nanoseconds
// (the clock of bpf_ktime_get_ns). The windows of consecutive Harvest calls
// are contiguous: each starts where the previous one ended.
type Window struct {
	StartMono, EndMono uint64
}

// DrainPath names how a Harvest emptied a map.
type DrainPath string

const (
	// DrainNone: no Harvest has run yet.
	DrainNone DrainPath = ""
	// DrainBatch: chunked BPF_MAP_LOOKUP_AND_DELETE_BATCH.
	DrainBatch DrainPath = "batch"
	// DrainIterate: the fallback for kernels whose batch operations do not
	// support LRU_PERCPU_HASH (expected below 5.6): iterate, then delete.
	DrainIterate DrainPath = "iterate"
)

// Harvester drains the flow maps of one loaded object. Harvest calls are
// serialised; Counters may run concurrently with them.
type Harvester struct {
	epochMap  *ebpf.Map
	stats     [2]*ebpf.Map
	telemetry *ebpf.Map
	numCPU    int

	mu    sync.Mutex
	epoch uint32 // the epoch the kernel is aggregating into
	start uint64 // start of the window the next Harvest closes
	// noBatch makes drains skip BatchLookupAndDelete. It is set after the
	// kernel reports the call unsupported, and by tests.
	noBatch bool
	path    DrainPath
	// batch is drainBatch; tests replace it to inject kernel errors.
	batch func(m *ebpf.Map, flows []Flow) ([]Flow, error)
	// keys and vals are the batch buffers, reused by every drain.
	keys []abi.FlowKey
	vals []abi.FlowMetrics
}

// NewHarvester returns a Harvester over the flow, epoch and telemetry maps of
// coll. The first window starts now. The caller keeps ownership of coll and
// must not use the harvester after closing it.
func NewHarvester(coll *ebpf.Collection) (*Harvester, error) {
	numCPU, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("count possible CPUs: %w", err)
	}
	h := &Harvester{
		numCPU: numCPU,
		keys:   make([]abi.FlowKey, drainChunk),
		vals:   make([]abi.FlowMetrics, drainChunk*numCPU),
	}
	h.batch = h.drainBatch
	for i := range h.stats {
		name := fmt.Sprintf("FLOW_STATS_%d", i)
		if h.stats[i], err = flowMap(coll, name, ebpf.LRUCPUHash, abi.FlowKey{}, abi.FlowMetrics{}); err != nil {
			return nil, err
		}
	}
	if h.epochMap, err = flowMap(coll, "FLOW_EPOCH", ebpf.Array, uint32(0), uint32(0)); err != nil {
		return nil, err
	}
	if h.telemetry, err = flowMap(coll, "RECEPTOR_TELEMETRY", ebpf.PerCPUArray, uint32(0), abi.ReceptorCounters{}); err != nil {
		return nil, err
	}

	// Continue from whatever epoch the kernel is on.
	if err := h.epochMap.Lookup(uint32(0), &h.epoch); err != nil {
		return nil, fmt.Errorf("read FLOW_EPOCH: %w", err)
	}
	if h.epoch > 1 {
		return nil, fmt.Errorf("FLOW_EPOCH is %d, want 0 or 1", h.epoch)
	}
	if h.start, err = monotonicNs(); err != nil {
		return nil, err
	}
	return h, nil
}

// flowMap returns the map called name from coll after checking its type and
// that its key and value are the size of key and value.
func flowMap(coll *ebpf.Collection, name string, typ ebpf.MapType, key, value any) (*ebpf.Map, error) {
	m := coll.Maps[name]
	if m == nil {
		return nil, fmt.Errorf("collection has no %s map", name)
	}
	keySize, valueSize := sizeof(key), sizeof(value)
	if m.Type() != typ || int(m.KeySize()) != keySize || int(m.ValueSize()) != valueSize {
		return nil, fmt.Errorf("map %s is %s with key %d and value %d bytes, want %s with %d and %d",
			name, m.Type(), m.KeySize(), m.ValueSize(), typ, keySize, valueSize)
	}
	return m, nil
}

// Harvest closes the current window: it records the window end, flips
// FLOW_EPOCH so the kernel starts a new window in the other map, then empties
// the map of the window just closed.
//
// An update from a program that read the old epoch just before the flip may
// land in that map after it was emptied. Such a late write is not lost: the
// drain of the same map two windows later returns it, attributed to that
// window (SRS 5.3 item 4).
//
// If the drain fails part way, the flows already removed from the map are
// returned with the error; the entries it did not reach are returned by the
// drain of that map two windows later.
func (h *Harvester) Harvest() (Window, []Flow, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	end, err := monotonicNs()
	if err != nil {
		return Window{}, nil, err
	}
	old := h.epoch
	if err := h.epochMap.Update(uint32(0), 1-old, ebpf.UpdateAny); err != nil {
		return Window{}, nil, fmt.Errorf("flip FLOW_EPOCH from %d: %w", old, err)
	}
	win := Window{StartMono: h.start, EndMono: end}
	h.epoch, h.start = 1-old, end

	flows, err := h.drain(h.stats[old])
	if err != nil {
		return win, flows, fmt.Errorf("drain FLOW_STATS_%d: %w", old, err)
	}
	return win, flows, nil
}

// DrainPath reports how the latest Harvest emptied its map.
func (h *Harvester) DrainPath() DrainPath {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.path
}

// Counters returns the self-health counters of the BPF programs, summed over
// all CPUs.
func (h *Harvester) Counters() (abi.ReceptorCounters, error) {
	var perCPU []abi.ReceptorCounters
	if err := h.telemetry.Lookup(uint32(0), &perCPU); err != nil {
		return abi.ReceptorCounters{}, fmt.Errorf("read RECEPTOR_TELEMETRY: %w", err)
	}
	var sum abi.ReceptorCounters
	for _, c := range perCPU {
		sum.RingbufDropped += c.RingbufDropped
		sum.SkbEventsFiltered += c.SkbEventsFiltered
		sum.SockCtxMisses += c.SockCtxMisses
		sum.PrecursorRatelimited += c.PrecursorRatelimited
	}
	return sum, nil
}

// drain empties m and returns its flows, preferring chunked batch
// lookup-and-delete.
func (h *Harvester) drain(m *ebpf.Map) ([]Flow, error) {
	var flows []Flow
	if !h.noBatch {
		var err error
		flows, err = h.batch(m, flows)
		switch {
		case err == nil:
			h.path = DrainBatch
			return flows, nil
		case errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.EOPNOTSUPP):
			// The kernel will not start supporting it: stop asking.
			h.noBatch = true
		case errors.Is(err, unix.ENOSPC):
			// A hash bucket holds more entries than one chunk. Iterate
			// for this drain only.
		default:
			h.path = DrainBatch
			return flows, err
		}
	}
	h.path = DrainIterate
	return h.drainIterate(m, flows)
}

// drainBatch removes entries from m in chunks of at most drainChunk keys and
// appends their flows to flows. The kernel reports the end of the map as
// ErrKeyNotExist, together with the last entries.
func (h *Harvester) drainBatch(m *ebpf.Map, flows []Flow) ([]Flow, error) {
	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookupAndDelete(&cursor, h.keys, h.vals, nil)
		for i := range n {
			flows = append(flows, Flow{
				Key:     h.keys[i],
				Metrics: Reduce(h.vals[i*h.numCPU : (i+1)*h.numCPU]),
			})
		}
		switch {
		case errors.Is(err, ebpf.ErrKeyNotExist):
			return flows, nil
		case err != nil:
			return flows, err
		case n == 0:
			return flows, nil
		}
	}
}

// drainIterate is the fallback for kernels without batch support for the
// flow map type: it reads every entry, then deletes the ones it read. An
// update that lands between the read and the delete is lost, which the batch
// path avoids.
func (h *Harvester) drainIterate(m *ebpf.Map, flows []Flow) ([]Flow, error) {
	for range maxIterateRounds {
		var (
			key    abi.FlowKey
			perCPU []abi.FlowMetrics
			keys   []abi.FlowKey
		)
		it := m.Iterate()
		for it.Next(&key, &perCPU) {
			keys = append(keys, key)
			flows = append(flows, Flow{Key: key, Metrics: Reduce(perCPU)})
		}
		iterErr := it.Err()

		var errs []error
		for _, k := range keys {
			if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return flows, errors.Join(errs...)
		}
		// The map changed under the iteration (an LRU eviction removed a
		// key): what it read is deleted, so go again for the rest.
		if !errors.Is(iterErr, ebpf.ErrIterationAborted) {
			return flows, iterErr
		}
	}
	return flows, ebpf.ErrIterationAborted
}

// monotonicNs is CLOCK_MONOTONIC in nanoseconds, the clock behind
// bpf_ktime_get_ns.
func monotonicNs() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	return uint64(ts.Nano()), nil
}

// sizeof is the encoded size of a fixed-size value such as a map key.
func sizeof(v any) int { return binary.Size(v) }
