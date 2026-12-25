//go:build privileged

package harvest

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfload"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
	"github.com/ardikabs/projectautonoma/internal/kernlayout"
)

const (
	ipprotoTCP = 6
	afInet     = 2
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}
}

// loadSensors loads the production object with the running kernel's layout
// and attaches its programs, the `udp_` group optional as receptord loads it.
// Cleanup closes it.
func loadSensors(t *testing.T) *ebpf.Collection {
	t.Helper()
	requireRoot(t)
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatalf("load kernel BTF: %v", err)
	}
	layout, err := kernlayout.Resolve(kspec)
	if err != nil {
		t.Fatalf("resolve kernel layout:\n%v", err)
	}
	spec, err := bpfload.ParseSpec(bpfobj.Receptord())
	if err != nil {
		t.Fatal(err)
	}
	objs, err := bpfload.InstantiateWith(spec, abi.ReceptorConfig{Layout: layout},
		bpfload.Options{OptionalPrefixes: []string{"udp_"}})
	if err != nil {
		t.Fatalf("instantiate production object: %v", err)
	}
	t.Cleanup(func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close objects: %v", err)
		}
	})
	return objs.Collection
}

// loadMaps creates the production object's maps without loading or attaching
// any program, so nothing but the test writes to them.
func loadMaps(t *testing.T) *ebpf.Collection {
	t.Helper()
	requireRoot(t)
	spec, err := bpfload.ParseSpec(bpfobj.Receptord())
	if err != nil {
		t.Fatal(err)
	}
	spec.Programs = map[string]*ebpf.ProgramSpec{}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("create maps: %v", err)
	}
	t.Cleanup(coll.Close)
	return coll
}

// drainPaths are the two ways Harvest empties a map; every test that
// depends on the drain runs on both.
var drainPaths = []struct {
	name    string
	iterate bool
}{
	{"batch", false},
	{"iterate", true},
}

// newHarvester returns a harvester over coll that uses the iterate fallback
// when iterate is set.
func newHarvester(t *testing.T, coll *ebpf.Collection, iterate bool) *Harvester {
	t.Helper()
	h, err := NewHarvester(coll)
	if err != nil {
		t.Fatalf("NewHarvester: %v", err)
	}
	if iterate {
		h.noBatch = true
	}
	return h
}

func epochOf(t *testing.T, coll *ebpf.Collection) uint32 {
	t.Helper()
	var e uint32
	if err := coll.Maps["FLOW_EPOCH"].Lookup(uint32(0), &e); err != nil {
		t.Fatalf("FLOW_EPOCH lookup: %v", err)
	}
	return e
}

func monoNow(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// flowsWhere returns the flows that match.
func flowsWhere(flows []Flow, match func(abi.FlowKey) bool) []Flow {
	var out []Flow
	for _, f := range flows {
		if match(f.Key) {
			out = append(out, f)
		}
	}
	return out
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// echoConn sends n bytes on a loopback TCP connection to an echo server,
// reads them back, and closes both ends. It returns the server port.
func echoConn(t *testing.T, n int) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	served := make(chan struct{})
	go func() {
		defer close(served)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c) // until the client closes
	}()

	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	wrote := make(chan error, 1)
	go func() {
		_, err := client.Write(make([]byte, n))
		wrote <- err
	}()
	if _, err := io.ReadFull(client, make([]byte, n)); err != nil {
		t.Fatalf("read %d echoed bytes: %v", n, err)
	}
	if err := <-wrote; err != nil {
		t.Fatalf("write %d bytes: %v", n, err)
	}
	client.Close()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("echo server did not see the close")
	}
	return port
}

func TestHarvestWindows(t *testing.T) {
	const n = 64 << 10
	for _, path := range drainPaths {
		t.Run(path.name, func(t *testing.T) {
			coll := loadSensors(t)
			h := newHarvester(t, coll, path.iterate)

			port := echoConn(t, n)
			// Both sockets are closed; give the final close transitions
			// (which flush the last counter deltas) time to land in the
			// current window.
			time.Sleep(300 * time.Millisecond)

			isEgress := func(k abi.FlowKey) bool {
				return k.Protocol == ipprotoTCP && k.Direction == abi.DirectionEgress && int(k.RemotePort) == port
			}
			isIngress := func(k abi.FlowKey) bool {
				return k.Protocol == ipprotoTCP && k.Direction == abi.DirectionIngress && int(k.LocalPort) == port
			}

			win1, flows1, err := h.Harvest()
			if err != nil {
				t.Fatalf("Harvest 1: %v", err)
			}
			for _, f := range flows1 {
				t.Logf("window 1 flow %+v: %+v", f.Key, f.Metrics)
			}
			if win1.StartMono == 0 || win1.EndMono <= win1.StartMono {
				t.Errorf("window 1 = %+v, want 0 < start < end", win1)
			}

			eg := flowsWhere(flows1, isEgress)
			if len(eg) != 1 {
				t.Fatalf("%d EGRESS flows for port %d in the first Harvest, want 1: %+v", len(eg), port, flows1)
			}
			e := eg[0].Metrics
			if e.TxBytes < n || e.RxBytes < n || e.ConnectAttempts != 1 || e.ConnectSuccesses != 1 || e.ActiveCloses != 1 {
				t.Errorf("EGRESS %+v: want tx_bytes and rx_bytes >= %d, connect_attempts 1, connect_successes 1, active_closes 1", e, n)
			}
			if e.SrttSamples == 0 || e.SrttMinUs < 1 || e.SrttMaxUs < e.SrttMinUs {
				t.Errorf("EGRESS srtt samples %d min %d max %d, want samples > 0 and 1 <= min <= max", e.SrttSamples, e.SrttMinUs, e.SrttMaxUs)
			}
			in := flowsWhere(flows1, isIngress)
			if len(in) != 1 {
				t.Fatalf("%d INGRESS flows for port %d in the first Harvest, want 1: %+v", len(in), port, flows1)
			}
			if i := in[0].Metrics; i.RxBytes < n || i.TxBytes < n {
				t.Errorf("INGRESS %+v: want rx_bytes and tx_bytes >= %d", i, n)
			}

			// The drain deleted what it read: the old map (epoch 0 at the
			// start) no longer holds the keys.
			for _, f := range append(eg, in...) {
				var perCPU []abi.FlowMetrics
				if err := coll.Maps["FLOW_STATS_0"].Lookup(f.Key, &perCPU); !errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Errorf("FLOW_STATS_0 lookup of %+v after the drain: %v, want ErrKeyNotExist", f.Key, err)
				}
			}

			// No traffic since: the second Harvest drains the other map, the
			// third drains the first map again. If the drain did not delete,
			// the third would return the flows once more.
			win2, flows2, err := h.Harvest()
			if err != nil {
				t.Fatalf("Harvest 2: %v", err)
			}
			win3, flows3, err := h.Harvest()
			if err != nil {
				t.Fatalf("Harvest 3: %v", err)
			}
			for i, flows := range [][]Flow{flows2, flows3} {
				for _, f := range flows {
					if isEgress(f.Key) || isIngress(f.Key) {
						t.Errorf("Harvest %d returned %+v again: %+v", i+2, f.Key, f.Metrics)
					}
				}
			}
			if win2.StartMono != win1.EndMono || win3.StartMono != win2.EndMono {
				t.Errorf("windows %+v, %+v, %+v: want each to start where the previous ended", win1, win2, win3)
			}
			if win3.EndMono <= win2.EndMono || win2.EndMono <= win1.EndMono {
				t.Errorf("window ends %d, %d, %d: want them to increase", win1.EndMono, win2.EndMono, win3.EndMono)
			}
			t.Logf("drain path %s", h.DrainPath())
		})
	}
}

func TestHarvestFlipsEpoch(t *testing.T) {
	for _, path := range drainPaths {
		t.Run(path.name, func(t *testing.T) {
			coll := loadMaps(t)
			h := newHarvester(t, coll, path.iterate)
			if got := epochOf(t, coll); got != 0 {
				t.Fatalf("initial FLOW_EPOCH %d, want 0", got)
			}
			created := monoNow(t)
			prevEnd := uint64(0)
			for i := 1; i <= 5; i++ {
				before := monoNow(t)
				win, _, err := h.Harvest()
				after := monoNow(t)
				if err != nil {
					t.Fatalf("Harvest %d: %v", i, err)
				}
				if want := uint32(i % 2); epochOf(t, coll) != want {
					t.Errorf("FLOW_EPOCH after Harvest %d is %d, want %d", i, epochOf(t, coll), want)
				}
				if win.EndMono < before || win.EndMono > after {
					t.Errorf("Harvest %d window end %d outside [%d, %d]", i, win.EndMono, before, after)
				}
				if i == 1 && (win.StartMono > before || win.StartMono < created-uint64(time.Minute)) {
					t.Errorf("first window start %d: want the time the harvester was created", win.StartMono)
				}
				if i > 1 && win.StartMono != prevEnd {
					t.Errorf("Harvest %d window start %d, want previous end %d", i, win.StartMono, prevEnd)
				}
				prevEnd = win.EndMono
			}
		})
	}

	t.Run("StartsFromCurrentEpoch", func(t *testing.T) {
		coll := loadMaps(t)
		if err := coll.Maps["FLOW_EPOCH"].Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		h := newHarvester(t, coll, false)
		// A flow written to the active map (1) is what the first Harvest
		// must drain.
		key := synthKey(7)
		if err := coll.Maps["FLOW_STATS_1"].Update(key, synthMetrics(7), ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		_, flows, err := h.Harvest()
		if err != nil {
			t.Fatal(err)
		}
		if got := flowsWhere(flows, func(k abi.FlowKey) bool { return k == key }); len(got) != 1 {
			t.Errorf("first Harvest from epoch 1 returned %d flows for the key in FLOW_STATS_1, want 1", len(got))
		}
		if got := epochOf(t, coll); got != 0 {
			t.Errorf("FLOW_EPOCH after the first Harvest is %d, want 0", got)
		}
	})
}

const synthCgroup = 0xC0FFEE

func synthKey(i int) abi.FlowKey {
	return abi.FlowKey{
		CgroupID:   synthCgroup,
		RemoteIP:   [16]byte{10: 0xff, 11: 0xff, 12: 10, 13: 0, 14: byte(i >> 8), 15: byte(i)},
		RemotePort: uint16(i),
		Protocol:   ipprotoTCP,
		Direction:  abi.DirectionEgress,
		Family:     afInet,
	}
}

// synthMetrics is the per-CPU value of flow i: every CPU adds to the
// counters; CPU 0 has no RTT samples (with garbage min and max that must be
// ignored) unless it is the only CPU.
func synthMetrics(i int) []abi.FlowMetrics {
	n := ebpf.MustPossibleCPU()
	out := make([]abi.FlowMetrics, n)
	for c := range out {
		m := abi.FlowMetrics{
			TxBytes:   uint64(1000*i + c + 1),
			RxBytes:   uint64(c + 1),
			TxPackets: 2,
			RxPackets: 1,
		}
		if c != 0 || n == 1 {
			m.SrttSamples = uint32(c + 1)
			m.SrttSumUs = uint64(50 * (c + 1))
			m.SrttMinUs = uint32(1000 + 10*c + i)
			m.SrttMaxUs = uint32(2000 + 10*c + i)
		} else {
			m.SrttMinUs = 1
			m.SrttMaxUs = 1 << 30
		}
		out[c] = m
	}
	return out
}

// synthWant is synthMetrics(i) reduced, in closed form.
func synthWant(i int) abi.FlowMetrics {
	n := ebpf.MustPossibleCPU()
	want := abi.FlowMetrics{
		TxBytes:   uint64(n*1000*i + n*(n+1)/2),
		RxBytes:   uint64(n * (n + 1) / 2),
		TxPackets: uint64(2 * n),
		RxPackets: uint64(n),
	}
	first := 1
	if n == 1 {
		first = 0
	}
	for c := first; c < n; c++ {
		want.SrttSamples += uint32(c + 1)
		want.SrttSumUs += uint64(50 * (c + 1))
	}
	want.SrttMinUs = uint32(1000 + 10*first + i)
	want.SrttMaxUs = uint32(2000 + 10*(n-1) + i)
	return want
}

// TestHarvestDrainsInChunks fills the active map with several times more
// flows than one chunk holds and checks every flow comes back, reduced
// across the CPUs, and is gone afterwards.
func TestHarvestDrainsInChunks(t *testing.T) {
	const flows = 3*256 + 17
	for _, path := range drainPaths {
		t.Run(path.name, func(t *testing.T) {
			coll := loadMaps(t)
			h := newHarvester(t, coll, path.iterate)
			active := coll.Maps[fmt.Sprintf("FLOW_STATS_%d", epochOf(t, coll))]
			for i := range flows {
				if err := active.Update(synthKey(i), synthMetrics(i), ebpf.UpdateAny); err != nil {
					t.Fatalf("seed flow %d: %v", i, err)
				}
			}

			_, got, err := h.Harvest()
			if err != nil {
				t.Fatalf("Harvest: %v", err)
			}
			if len(got) != flows {
				t.Fatalf("Harvest returned %d flows, want %d", len(got), flows)
			}
			seen := map[abi.FlowKey]bool{}
			for _, f := range got {
				if seen[f.Key] {
					t.Fatalf("flow %+v returned twice", f.Key)
				}
				seen[f.Key] = true
				i := int(f.Key.RemotePort)
				if f.Key != synthKey(i) {
					t.Fatalf("unexpected key %+v", f.Key)
				}
				if want := synthWant(i); f.Metrics != want {
					t.Fatalf("flow %d: got %+v, want %+v", i, f.Metrics, want)
				}
			}

			// Drain deleted everything: two more Harvests visit both maps.
			for round := 2; round <= 3; round++ {
				_, again, err := h.Harvest()
				if err != nil {
					t.Fatalf("Harvest %d: %v", round, err)
				}
				if len(again) != 0 {
					t.Errorf("Harvest %d returned %d flows, want none", round, len(again))
				}
			}
		})
	}
}

// TestHarvestLateWrite is SRS 5.3 item 4: an update that lands in a map after
// its drain is not lost; the drain of that map two windows later returns it.
func TestHarvestLateWrite(t *testing.T) {
	coll := loadMaps(t)
	h := newHarvester(t, coll, false)
	if _, _, err := h.Harvest(); err != nil { // drains map 0; map 1 is active
		t.Fatal(err)
	}
	key := synthKey(42)
	// A program that read epoch 0 before the flip writes to map 0 now.
	if err := coll.Maps["FLOW_STATS_0"].Update(key, synthMetrics(42), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	_, next, err := h.Harvest() // drains map 1
	if err != nil {
		t.Fatal(err)
	}
	if got := flowsWhere(next, func(k abi.FlowKey) bool { return k == key }); len(got) != 0 {
		t.Fatalf("the next window returned the late write: %+v", got)
	}
	_, later, err := h.Harvest() // drains map 0 again
	if err != nil {
		t.Fatal(err)
	}
	got := flowsWhere(later, func(k abi.FlowKey) bool { return k == key })
	if len(got) != 1 || got[0].Metrics != synthWant(42) {
		t.Fatalf("two windows later got %+v, want the late write %+v", got, synthWant(42))
	}
}

func TestHarvestCounters(t *testing.T) {
	coll := loadMaps(t)
	h := newHarvester(t, coll, false)
	got, err := h.Counters()
	if err != nil {
		t.Fatal(err)
	}
	if got != (abi.ReceptorCounters{}) {
		t.Fatalf("fresh counters %+v, want zero", got)
	}

	n := ebpf.MustPossibleCPU()
	perCPU := make([]abi.ReceptorCounters, n)
	var want abi.ReceptorCounters
	for c := range perCPU {
		perCPU[c] = abi.ReceptorCounters{
			RingbufDropped:       uint64(1 + c),
			SkbEventsFiltered:    uint64(10 * (1 + c)),
			SockCtxMisses:        uint64(100 * (1 + c)),
			PrecursorRatelimited: uint64(1000 * (1 + c)),
		}
		want.RingbufDropped += perCPU[c].RingbufDropped
		want.SkbEventsFiltered += perCPU[c].SkbEventsFiltered
		want.SockCtxMisses += perCPU[c].SockCtxMisses
		want.PrecursorRatelimited += perCPU[c].PrecursorRatelimited
	}
	if err := coll.Maps["RECEPTOR_TELEMETRY"].Update(uint32(0), perCPU, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	got, err = h.Counters()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("Counters = %+v, want %+v summed over %d CPUs", got, want, n)
	}
}

func TestNewHarvesterRejectsMissingMap(t *testing.T) {
	coll := loadMaps(t)
	delete(coll.Maps, "FLOW_STATS_1")
	if _, err := NewHarvester(coll); err == nil {
		t.Fatal("NewHarvester succeeded without FLOW_STATS_1")
	}
}

// TestHarvestBatchFailures injects the errors the kernel can return from
// BatchLookupAndDelete and checks which fall back to iterate+delete: an
// unsupported call does, for good; a bucket larger than a chunk (ENOSPC) does,
// for that drain only; anything else is returned.
func TestHarvestBatchFailures(t *testing.T) {
	const flows = 300
	boom := errors.New("boom")
	for _, tc := range []struct {
		name         string
		err          error
		wantFallback bool
		wantSticky   bool
	}{
		{"NotSupported", fmt.Errorf("map batch lookup and delete: %w", ebpf.ErrNotSupported), true, true},
		{"EOPNOTSUPP", fmt.Errorf("map batch lookup and delete: %w", unix.EOPNOTSUPP), true, true},
		{"ENOSPC", fmt.Errorf("map batch lookup and delete: %w", unix.ENOSPC), true, false},
		{"Other", boom, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coll := loadMaps(t)
			h := newHarvester(t, coll, false)
			calls := 0
			h.batch = func(*ebpf.Map, []Flow) ([]Flow, error) {
				calls++
				return nil, tc.err
			}
			seed := func() {
				active := coll.Maps[fmt.Sprintf("FLOW_STATS_%d", epochOf(t, coll))]
				for i := range flows {
					if err := active.Update(synthKey(i), synthMetrics(i), ebpf.UpdateAny); err != nil {
						t.Fatalf("seed flow %d: %v", i, err)
					}
				}
			}
			seed()

			_, got, err := h.Harvest()
			if !tc.wantFallback {
				if !errors.Is(err, boom) {
					t.Fatalf("Harvest error %v, want the injected one", err)
				}
				if h.DrainPath() != DrainBatch {
					t.Errorf("drain path %q, want %q", h.DrainPath(), DrainBatch)
				}
				return
			}
			if err != nil {
				t.Fatalf("Harvest: %v", err)
			}
			if len(got) != flows {
				t.Fatalf("Harvest returned %d flows, want %d from the iterate fallback", len(got), flows)
			}
			for _, f := range got {
				if want := synthWant(int(f.Key.RemotePort)); f.Metrics != want {
					t.Fatalf("flow %d: got %+v, want %+v", f.Key.RemotePort, f.Metrics, want)
				}
			}
			if h.DrainPath() != DrainIterate {
				t.Errorf("drain path %q, want %q", h.DrainPath(), DrainIterate)
			}
			if h.noBatch != tc.wantSticky {
				t.Errorf("noBatch = %v after the failure, want %v", h.noBatch, tc.wantSticky)
			}

			// The next Harvest asks the kernel again unless the failure was
			// permanent.
			seed() // the other map is active now
			if _, got, err = h.Harvest(); err != nil || len(got) != flows {
				t.Fatalf("second Harvest: %d flows, error %v, want %d flows", len(got), err, flows)
			}
			if wantCalls := map[bool]int{true: 1, false: 2}[tc.wantSticky]; calls != wantCalls {
				t.Errorf("batch drain tried %d times over two Harvests, want %d", calls, wantCalls)
			}
		})
	}
}
