package batch

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"google.golang.org/protobuf/proto"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/cgroups"
	"github.com/ardikabs/projectautonoma/internal/harvest"
	"github.com/ardikabs/projectautonoma/internal/podmeta"
)

const (
	testUID = "1b2c3d4e-5f60-4a7b-8c9d-0123456789ab"
	testCtr = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// cgroupTree is a temporary cgroup v2 look-alike with a Resolver over it.
type cgroupTree struct {
	t    *testing.T
	root string
	res  *cgroups.Resolver
	ids  map[string]uint64 // relative path -> directory inode
}

func newTree(t *testing.T, rels ...string) *cgroupTree {
	t.Helper()
	root := t.TempDir()
	tr := &cgroupTree{t: t, root: root, ids: map[string]uint64{}}
	for _, rel := range rels {
		dir := filepath.Join(root, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		tr.ids[rel] = uint64(fi.Sys().(*syscall.Stat_t).Ino)
	}
	tr.res = cgroups.NewResolver(root)
	return tr
}

func (tr *cgroupTree) dir(rel string) string { return filepath.Join(tr.root, rel) }

// fakeSamples serves scripted cgroup samples and records every read.
type fakeSamples struct {
	samples map[string]cgroups.Sample // by directory
	errs    map[string]error
	reads   []string // directories read, in order
	monos   []uint64
}

func newFakeSamples() *fakeSamples {
	return &fakeSamples{samples: map[string]cgroups.Sample{}, errs: map[string]error{}}
}

func (f *fakeSamples) read(dir string, mono uint64) (cgroups.Sample, error) {
	f.reads = append(f.reads, dir)
	f.monos = append(f.monos, mono)
	if err := f.errs[dir]; err != nil {
		return cgroups.Sample{}, err
	}
	s, ok := f.samples[dir]
	if !ok {
		return cgroups.Sample{}, fmt.Errorf("no sample for %s", dir)
	}
	s.MonoNs = mono
	return s, nil
}

func (f *fakeSamples) readCount(dir string) int {
	n := 0
	for _, d := range f.reads {
		if d == dir {
			n++
		}
	}
	return n
}

func testMeta(maxBytes int) (Meta, *int) {
	boots := new(int)
	return Meta{
		Version:       "v0.1.0-test",
		NodeName:      "node-a",
		KernelRelease: "6.8.0-test",
		BootTimeFn: func() uint64 {
			*boots++
			return 1_700_000_000_000_000_000 + uint64(*boots)
		},
		MaxBytes: maxBytes,
	}, boots
}

func v4(a, b, c, d byte) [16]byte {
	return [16]byte{10: 0xff, 11: 0xff, 12: a, 13: b, 14: c, 15: d}
}

func v6Loopback() [16]byte { return [16]byte{15: 1} }

func snapshotByID(t *testing.T, b *autonomav1.ReceptorTelemetryBatch, id uint64) *autonomav1.WorkloadSnapshot {
	t.Helper()
	for _, w := range b.GetWorkloads() {
		if w.GetCgroupId() == id {
			return w
		}
	}
	t.Fatalf("no snapshot for cgroup %d in %v", id, b.GetWorkloads())
	return nil
}

func TestBuildGroupsAndConverts(t *testing.T) {
	podRel := "kubepods/burstable/pod" + testUID + "/" + testCtr
	unitRel := "system.slice/sshd.service"
	tr := newTree(t, podRel, unitRel)
	podID, unitID := tr.ids[podRel], tr.ids[unitRel]

	pods := podmeta.Static{testUID: {
		Namespace: "shop", Name: "cart-0", UID: testUID,
		ContainerNames: map[string]string{testCtr: "app"},
	}}
	fs := newFakeSamples()
	fs.samples[tr.dir(podRel)] = cgroups.Sample{
		CPUUsageUsec: 1_000, MemoryCurrent: 4096, MemoryPeak: 8192, HasPeak: true,
		PSICPUSome: 10, HasPSI: true, HasPSICPUFull: true,
	}
	fs.samples[tr.dir(unitRel)] = cgroups.Sample{CPUUsageUsec: 50, MemoryCurrent: 1024}

	meta, boots := testMeta(0)
	b := NewBuilder(meta, tr.res, pods, fs.read)

	flows := []harvest.Flow{
		{
			Key: abi.FlowKey{
				CgroupID: podID, RemoteIP: v4(10, 1, 2, 3), RemotePort: 5432,
				Protocol: 6, Direction: abi.DirectionEgress, Family: 2,
			},
			Metrics: abi.FlowMetrics{
				TxBytes: 100, RxBytes: 200, TxPackets: 3, RxPackets: 4,
				SrttSumUs: 900, SrttMinUs: 100, SrttMaxUs: 500, SrttSamples: 3,
				Retransmits: 1, ConnectAttempts: 2, ConnectSuccesses: 1, ConnectFailures: 1, ActiveCloses: 5,
			},
		},
		{
			Key: abi.FlowKey{
				CgroupID: podID, RemoteIP: v6Loopback(), LocalPort: 8080,
				Protocol: 6, Direction: abi.DirectionIngress, Family: 10,
			},
			Metrics: abi.FlowMetrics{TxBytes: 7, RxBytes: 9},
		},
		{
			Key: abi.FlowKey{
				CgroupID: unitID, RemoteIP: v4(192, 168, 0, 9), RemotePort: 53,
				Protocol: 17, Direction: abi.DirectionEgress, Family: 2,
			},
			Metrics: abi.FlowMetrics{TxBytes: 31},
		},
	}
	events := []abi.PrecursorEvent{{
		KtimeNs: 150, CgroupID: podID, RemoteIP: v4(10, 1, 2, 3), RemotePort: 5432, LocalPort: 41000,
		ReasonCode: 111, Protocol: 6, Direction: abi.DirectionEgress,
		SignalKind: abi.SignalConnectFailure, Family: 2,
	}}
	health := &autonomav1.ReceptorSelfHealth{GrpcBatchesDropped: 7, TrackedCgroups: 2}

	out := b.Build(Input{Window: harvest.Window{StartMono: 100, EndMono: 200}, Flows: flows, Events: events, Health: health}, nil)
	if len(out) != 1 {
		t.Fatalf("Build returned %d batches, want 1", len(out))
	}
	got := out[0]
	if got.GetReceptordVersion() != "v0.1.0-test" || got.GetNodeName() != "node-a" || got.GetKernelRelease() != "6.8.0-test" {
		t.Errorf("identity = %q %q %q", got.GetReceptordVersion(), got.GetNodeName(), got.GetKernelRelease())
	}
	if got.GetSequenceNo() != 1 || got.GetWindowPart() != 0 || got.GetWindowPartCount() != 1 {
		t.Errorf("seq %d part %d/%d, want 1 and 0/1", got.GetSequenceNo(), got.GetWindowPart(), got.GetWindowPartCount())
	}
	if got.GetWindowStartMonoNs() != 100 || got.GetWindowEndMonoNs() != 200 {
		t.Errorf("window = [%d, %d], want [100, 200]", got.GetWindowStartMonoNs(), got.GetWindowEndMonoNs())
	}
	if want := uint64(1_700_000_000_000_000_001); got.GetBootTimeUnixNs() != want || *boots != 1 {
		t.Errorf("boot time %d (calls %d), want %d from one call", got.GetBootTimeUnixNs(), *boots, want)
	}
	if !proto.Equal(got.GetSelfHealth(), health) {
		t.Errorf("self health = %v, want %v", got.GetSelfHealth(), health)
	}
	if got.GetSelfHealth() == health {
		t.Error("self health aliases the caller's message, want a copy")
	}
	if len(got.GetWorkloads()) != 2 {
		t.Fatalf("%d workloads, want 2", len(got.GetWorkloads()))
	}

	pod := snapshotByID(t, got, podID)
	if pod.GetCgroupPath() != "/"+podRel || pod.GetNamespace() != "shop" || pod.GetPodUid() != testUID ||
		pod.GetPodName() != "cart-0" || pod.GetContainerName() != "app" || pod.GetContainerId() != testCtr ||
		pod.GetSystemdUnit() != "" {
		t.Errorf("pod snapshot metadata = %v", pod)
	}
	if pod.GetResources() != nil {
		t.Errorf("first window resources = %v, want nil (baseline only)", pod.GetResources())
	}
	if len(pod.GetFlows()) != 2 || len(pod.GetSignals()) != 1 {
		t.Fatalf("pod has %d flows and %d signals, want 2 and 1", len(pod.GetFlows()), len(pod.GetSignals()))
	}

	f4 := pod.GetFlows()[0]
	if f4.GetFamily() != autonomav1.Family_FAMILY_IPV4 || f4.GetDirection() != autonomav1.Direction_DIRECTION_EGRESS ||
		f4.GetProtocol() != autonomav1.Protocol_PROTOCOL_TCP {
		t.Errorf("v4 flow enums = %v %v %v", f4.GetFamily(), f4.GetDirection(), f4.GetProtocol())
	}
	if !bytes.Equal(f4.GetRemoteIp(), []byte{10, 1, 2, 3}) {
		t.Errorf("v4 remote_ip = %v, want the 4 bytes 10.1.2.3", f4.GetRemoteIp())
	}
	if f4.GetRemotePort() != 5432 || f4.GetLocalPort() != 0 {
		t.Errorf("v4 ports = %d/%d", f4.GetRemotePort(), f4.GetLocalPort())
	}
	wantV4 := &autonomav1.FlowWindowRecord{
		Direction: autonomav1.Direction_DIRECTION_EGRESS, Protocol: autonomav1.Protocol_PROTOCOL_TCP,
		Family: autonomav1.Family_FAMILY_IPV4, RemoteIp: []byte{10, 1, 2, 3}, RemotePort: 5432,
		TxBytes: 100, RxBytes: 200, TxPackets: 3, RxPackets: 4,
		ConnectSuccesses: 1, ConnectFailures: 1, ConnectAttempts: 2, ActiveCloses: 5,
		SrttSumUs: 900, SrttMinUs: 100, SrttMaxUs: 500, SrttSamples: 3, Retransmits: 1,
	}
	if !proto.Equal(f4, wantV4) {
		t.Errorf("v4 flow = %v\nwant %v", f4, wantV4)
	}

	f6 := pod.GetFlows()[1]
	if f6.GetFamily() != autonomav1.Family_FAMILY_IPV6 || f6.GetDirection() != autonomav1.Direction_DIRECTION_INGRESS {
		t.Errorf("v6 flow enums = %v %v", f6.GetFamily(), f6.GetDirection())
	}
	loopback := v6Loopback()
	if !bytes.Equal(f6.GetRemoteIp(), loopback[:]) || len(f6.GetRemoteIp()) != 16 {
		t.Errorf("v6 remote_ip = %v, want the 16 bytes of ::1", f6.GetRemoteIp())
	}
	if f6.GetLocalPort() != 8080 || f6.GetRemotePort() != 0 {
		t.Errorf("v6 ports = local %d remote %d", f6.GetLocalPort(), f6.GetRemotePort())
	}

	sig := pod.GetSignals()[0]
	wantSig := &autonomav1.PrecursorRecord{
		MonoNs: 150, Kind: autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE,
		Direction: autonomav1.Direction_DIRECTION_EGRESS, Protocol: autonomav1.Protocol_PROTOCOL_TCP,
		Family: autonomav1.Family_FAMILY_IPV4, RemoteIp: []byte{10, 1, 2, 3},
		RemotePort: 5432, LocalPort: 41000, ReasonCode: 111,
	}
	if !proto.Equal(sig, wantSig) {
		t.Errorf("signal = %v\nwant %v", sig, wantSig)
	}

	unit := snapshotByID(t, got, unitID)
	if unit.GetCgroupPath() != "/"+unitRel || unit.GetSystemdUnit() != "sshd.service" ||
		unit.GetNamespace() != "" || unit.GetPodUid() != "" || unit.GetPodName() != "" {
		t.Errorf("unit snapshot metadata = %v", unit)
	}
	if len(unit.GetFlows()) != 1 || unit.GetFlows()[0].GetProtocol() != autonomav1.Protocol_PROTOCOL_UDP ||
		!bytes.Equal(unit.GetFlows()[0].GetRemoteIp(), []byte{192, 168, 0, 9}) {
		t.Errorf("unit flows = %v", unit.GetFlows())
	}

	// Second window: the baseline exists, so both cgroups carry a delta.
	prevPod := fs.samples[tr.dir(podRel)]
	prevPod.MonoNs = 200
	curPod := prevPod
	curPod.CPUUsageUsec = 1_700
	curPod.MemoryCurrent = 6000
	curPod.PSICPUSome = 25
	fs.samples[tr.dir(podRel)] = curPod
	curUnit := fs.samples[tr.dir(unitRel)]
	curUnit.CPUUsageUsec = 80
	fs.samples[tr.dir(unitRel)] = curUnit

	out = b.Build(Input{Window: harvest.Window{StartMono: 200, EndMono: 300}, Flows: flows[:2]}, nil)
	if len(out) != 1 {
		t.Fatalf("second Build returned %d batches, want 1", len(out))
	}
	second := out[0]
	if second.GetSequenceNo() != 2 {
		t.Errorf("second sequence_no = %d, want 2", second.GetSequenceNo())
	}
	if second.GetBootTimeUnixNs() != 1_700_000_000_000_000_002 {
		t.Errorf("second boot time = %d, want a fresh BootTimeFn call", second.GetBootTimeUnixNs())
	}
	if second.GetSelfHealth() != nil {
		t.Errorf("self health = %v, want nil when Input.Health is nil", second.GetSelfHealth())
	}
	if len(second.GetWorkloads()) != 1 {
		t.Fatalf("second build has %d workloads, want only the pod", len(second.GetWorkloads()))
	}
	wantPrev := prevPod
	wantCur := curPod
	wantCur.MonoNs = 300
	wantDelta := cgroups.Delta(wantPrev, wantCur)
	if gotDelta := second.GetWorkloads()[0].GetResources(); !proto.Equal(gotDelta, wantDelta) {
		t.Errorf("resources = %v\nwant %v", gotDelta, wantDelta)
	}
	if wantDelta.GetCpuUsageDeltaUsec() != 700 || wantDelta.GetSampleMonoNs() != 300 {
		t.Fatalf("test setup: delta = %v", wantDelta)
	}
	if got, want := fs.monos[len(fs.monos)-1], uint64(300); got != want {
		t.Errorf("sample read with mono %d, want the window end %d", got, want)
	}
	// Each read targets Root()+Path.
	if fs.readCount(tr.dir(podRel)) != 2 {
		t.Errorf("pod cgroup read %d times, want 2 (reads: %v)", fs.readCount(tr.dir(podRel)), fs.reads)
	}
}

func TestBuildFirstWindowHasNoResourcesThenReadFailureDropsBaseline(t *testing.T) {
	rel := "system.slice/db.service"
	tr := newTree(t, rel)
	id, dir := tr.ids[rel], tr.dir(rel)
	fs := newFakeSamples()
	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, nil, fs.read)
	flows := []harvest.Flow{{Key: abi.FlowKey{CgroupID: id, Protocol: 6, Direction: abi.DirectionIngress, Family: 2, RemoteIP: v4(1, 1, 1, 1)}}}
	build := func(end uint64) *autonomav1.WorkloadSnapshot {
		out := b.Build(Input{Window: harvest.Window{StartMono: end - 100, EndMono: end}, Flows: flows}, nil)
		return snapshotByID(t, out[0], id)
	}

	// A read failure on the first sight stores no baseline.
	fs.errs[dir] = errors.New("cgroup vanished")
	if got := build(100).GetResources(); got != nil {
		t.Errorf("window 1 (read fails) resources = %v, want nil", got)
	}
	delete(fs.errs, dir)

	fs.samples[dir] = cgroups.Sample{CPUUsageUsec: 1_000}
	if got := build(200).GetResources(); got != nil {
		t.Errorf("window 2 (first successful read) resources = %v, want nil", got)
	}

	fs.samples[dir] = cgroups.Sample{CPUUsageUsec: 1_500}
	got := build(300).GetResources()
	if got.GetCpuUsageDeltaUsec() != 500 || got.GetSampleMonoNs() != 300 {
		t.Errorf("window 3 resources = %v, want a 500 us delta at mono 300", got)
	}

	// A failing read gives nil and drops the baseline: a delta against the
	// window-3 sample would span two windows.
	fs.errs[dir] = errors.New("transient")
	if got := build(400).GetResources(); got != nil {
		t.Errorf("window 4 (read fails) resources = %v, want nil", got)
	}
	delete(fs.errs, dir)
	fs.samples[dir] = cgroups.Sample{CPUUsageUsec: 2_100}
	if got := build(500).GetResources(); got != nil {
		t.Errorf("window 5 resources = %v, want nil (re-baselined after the failed read)", got)
	}
	fs.samples[dir] = cgroups.Sample{CPUUsageUsec: 2_400}
	if got := build(600).GetResources(); got.GetCpuUsageDeltaUsec() != 300 {
		t.Errorf("window 6 resources = %v, want a 300 us delta over window 5..6", got)
	}
}

// A cgroup absent from a window is still sampled, so the delta it carries
// when it is back covers only the last window, not the time since it was
// last in a batch.
func TestBuildDeltaCoversOnlyTheLastWindow(t *testing.T) {
	rel := "system.slice/batch.service"
	tr := newTree(t, rel)
	id, dir := tr.ids[rel], tr.dir(rel)
	fs := newFakeSamples()
	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, nil, fs.read)
	flow := harvest.Flow{Key: abi.FlowKey{CgroupID: id, Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 1, 1, 1)}}

	usage := []uint64{100, 130, 170, 220} // CPU usage at the end of windows 1..4
	var out []*autonomav1.ReceptorTelemetryBatch
	for w, u := range usage {
		fs.samples[dir] = cgroups.Sample{CPUUsageUsec: u, MemoryCurrent: uint64(w+1) << 20}
		var flows []harvest.Flow
		if w == 0 || w == 3 { // seen in windows 1 and 4 only
			flows = []harvest.Flow{flow}
		}
		end := uint64(w+1) * 1000
		out = b.Build(Input{Window: harvest.Window{StartMono: end - 1000, EndMono: end}, Flows: flows}, nil)
		if w == 1 || w == 2 {
			if n := len(out[0].GetWorkloads()); n != 0 {
				t.Errorf("window %d: %d workloads, want none for an absent cgroup", w+1, n)
			}
		}
	}
	if n := fs.readCount(dir); n != 4 {
		t.Errorf("cgroup sampled %d times, want once per window (4)", n)
	}
	r := snapshotByID(t, out[0], id).GetResources()
	if r.GetCpuUsageDeltaUsec() != 50 || r.GetSampleMonoNs() != 4000 || r.GetMemoryCurrentBytes() != 4<<20 {
		t.Errorf("window 4 resources = %v, want the window 3..4 delta: 50 us at mono 4000, 4 MiB", r)
	}
}

func TestBuildForgetsCgroupsNotSeenFor120Windows(t *testing.T) {
	relX, relY := "system.slice/x.service", "system.slice/y.service"
	tr := newTree(t, relX, relY)
	idX, idY := tr.ids[relX], tr.ids[relY]
	fs := newFakeSamples()
	fs.samples[tr.dir(relX)] = cgroups.Sample{CPUUsageUsec: 100}
	fs.samples[tr.dir(relY)] = cgroups.Sample{CPUUsageUsec: 100}
	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, nil, fs.read)

	flowOf := func(id uint64) harvest.Flow {
		return harvest.Flow{Key: abi.FlowKey{CgroupID: id, Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 1, 1, 1)}}
	}
	window := uint64(0)
	build := func(ids ...uint64) *autonomav1.ReceptorTelemetryBatch {
		window++
		var flows []harvest.Flow
		for _, id := range ids {
			flows = append(flows, flowOf(id))
		}
		return b.Build(Input{Window: harvest.Window{StartMono: window * 100, EndMono: (window + 1) * 100}, Flows: flows}, nil)[0]
	}

	build(idX, idY) // window 1: both baselined
	for range 119 { // windows 2..120: neither seen, both still sampled
		build()
	}
	if len(b.state) != 2 {
		t.Fatalf("tracked cgroups after 119 empty windows = %d, want 2", len(b.state))
	}
	fs.samples[tr.dir(relX)] = cgroups.Sample{CPUUsageUsec: 150}
	fs.samples[tr.dir(relY)] = cgroups.Sample{CPUUsageUsec: 150}

	// Window 121: Y returns after 119 empty windows and still has its baseline.
	got := build(idY)
	if r := snapshotByID(t, got, idY).GetResources(); r.GetCpuUsageDeltaUsec() != 50 {
		t.Errorf("window 121: y resources = %v, want a 50 us delta (baseline kept after 119 windows)", r)
	}
	// X has now been unseen for 120 windows: its state is gone, and it is no
	// longer sampled.
	if len(b.state) != 1 {
		t.Errorf("tracked cgroups = %d, want 1 (x forgotten)", len(b.state))
	}
	reads := fs.readCount(tr.dir(relX))
	build(idY)
	if n := fs.readCount(tr.dir(relX)); n != reads {
		t.Errorf("forgotten x sampled again (%d reads, was %d)", n, reads)
	}

	// X comes back as a new cgroup, so it is only baselined.
	got = build(idX)
	if r := snapshotByID(t, got, idX).GetResources(); r != nil {
		t.Errorf("x resources on return = %v, want nil (re-baselined)", r)
	}
}

func TestBuildUnresolvedAndNodeScope(t *testing.T) {
	tr := newTree(t, "system.slice/a.service")
	fs := newFakeSamples()
	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, podmeta.Static{}, fs.read)

	const gone = 0xdead_beef
	flows := []harvest.Flow{{Key: abi.FlowKey{CgroupID: gone, Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(8, 8, 8, 8), RemotePort: 53}}}
	events := []abi.PrecursorEvent{
		{KtimeNs: 5, CgroupID: 0, SignalKind: abi.SignalSkbDrop, ReasonCode: 3, Protocol: 6, Direction: abi.DirectionIngress, Family: 0},
		{KtimeNs: 6, CgroupID: gone, SignalKind: abi.SignalZeroWinLocal, Protocol: 6, Direction: abi.DirectionIngress, Family: 10, RemoteIP: v6Loopback()},
		{KtimeNs: 7, CgroupID: 0, SignalKind: 99, Protocol: 17, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(9, 9, 9, 9)},
	}
	out := b.Build(Input{Window: harvest.Window{StartMono: 1, EndMono: 10}, Flows: flows, Events: events}, []string{"kube-system"})
	if len(out) != 1 || len(out[0].GetWorkloads()) != 2 {
		t.Fatalf("got %v, want one batch with two snapshots", out)
	}
	if len(fs.reads) != 0 {
		t.Errorf("sampled %v, want no reads for node scope or an unresolved cgroup", fs.reads)
	}

	node := out[0].GetWorkloads()[0]
	if node.GetCgroupId() != 0 || node.GetCgroupPath() != "" || node.GetResources() != nil || len(node.GetFlows()) != 0 {
		t.Errorf("node-scope snapshot = %v, want id 0 with no metadata, resources or flows", node)
	}
	if len(node.GetSignals()) != 2 {
		t.Fatalf("node-scope signals = %v, want 2", node.GetSignals())
	}
	if s := node.GetSignals()[0]; s.GetKind() != autonomav1.SignalKind_SIGNAL_SKB_DROP || s.GetReasonCode() != 3 || len(s.GetRemoteIp()) != 0 {
		t.Errorf("skb drop signal = %v, want kind SKB_DROP with no address (family 0)", s)
	}
	if s := node.GetSignals()[1]; s.GetKind() != autonomav1.SignalKind_SIGNAL_KIND_UNSPECIFIED ||
		s.GetProtocol() != autonomav1.Protocol_PROTOCOL_UDP || !bytes.Equal(s.GetRemoteIp(), []byte{9, 9, 9, 9}) {
		t.Errorf("unknown-kind signal = %v, want UNSPECIFIED kind and a 4-byte address", s)
	}

	lost := snapshotByID(t, out[0], gone)
	if lost.GetCgroupPath() != "" || lost.GetNamespace() != "" || lost.GetPodUid() != "" || lost.GetResources() != nil {
		t.Errorf("unresolved snapshot = %v, want only the cgroup id and records", lost)
	}
	if len(lost.GetFlows()) != 1 || len(lost.GetSignals()) != 1 {
		t.Errorf("unresolved snapshot has %d flows and %d signals, want 1 and 1", len(lost.GetFlows()), len(lost.GetSignals()))
	}
	if sig := lost.GetSignals()[0]; len(sig.GetRemoteIp()) != 16 || sig.GetFamily() != autonomav1.Family_FAMILY_IPV6 {
		t.Errorf("v6 signal = %v, want a 16-byte address", sig)
	}
}

func TestBuildExcludesNamespaces(t *testing.T) {
	uidShop := "aaaaaaaa-0000-4000-8000-000000000001"
	uidSys := "bbbbbbbb-0000-4000-8000-000000000002"
	ctrShop := "11" + testCtr[2:]
	ctrSys := "22" + testCtr[2:]
	shopRel := "kubepods/pod" + uidShop + "/" + ctrShop
	sysRel := "kubepods/pod" + uidSys + "/" + ctrSys
	unitRel := "system.slice/sshd.service"
	unknownRel := "kubepods/pod" + "cccccccc-0000-4000-8000-000000000003" + "/" + "33" + testCtr[2:]
	tr := newTree(t, shopRel, sysRel, unitRel, unknownRel)

	pods := podmeta.Static{
		uidShop: {Namespace: "shop", Name: "cart", ContainerNames: map[string]string{ctrShop: "app"}},
		uidSys:  {Namespace: "kube-system", Name: "coredns", ContainerNames: map[string]string{ctrSys: "coredns"}},
	}
	fs := newFakeSamples()
	for _, rel := range []string{shopRel, sysRel, unitRel, unknownRel} {
		fs.samples[tr.dir(rel)] = cgroups.Sample{CPUUsageUsec: 1}
	}
	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, pods, fs.read)

	var flows []harvest.Flow
	for _, rel := range []string{shopRel, sysRel, unitRel, unknownRel} {
		flows = append(flows, harvest.Flow{Key: abi.FlowKey{CgroupID: tr.ids[rel], Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 2, 3, 4)}})
	}
	events := []abi.PrecursorEvent{{KtimeNs: 1, CgroupID: tr.ids[sysRel], SignalKind: abi.SignalSkbDrop}}
	out := b.Build(Input{Window: harvest.Window{StartMono: 1, EndMono: 2}, Flows: flows, Events: events}, []string{"kube-system"})

	var ids []uint64
	for _, w := range out[0].GetWorkloads() {
		ids = append(ids, w.GetCgroupId())
	}
	slices.Sort(ids)
	want := []uint64{tr.ids[shopRel], tr.ids[unitRel], tr.ids[unknownRel]}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("snapshots for cgroups %v, want %v (kube-system dropped; shop, the unit and the pod with no metadata kept)", ids, want)
	}
	if fs.readCount(tr.dir(sysRel)) != 0 {
		t.Error("an excluded workload was sampled")
	}
	if got := snapshotByID(t, out[0], tr.ids[unknownRel]); got.GetNamespace() != "" || got.GetPodUid() != "cccccccc-0000-4000-8000-000000000003" {
		t.Errorf("pod without metadata = %v, want pod_uid only", got)
	}

	// Nothing excluded when the list is empty.
	out = b.Build(Input{Window: harvest.Window{StartMono: 2, EndMono: 3}, Flows: flows}, nil)
	if len(out[0].GetWorkloads()) != 4 {
		t.Errorf("without exclusions got %d snapshots, want 4", len(out[0].GetWorkloads()))
	}
}

func TestBuildFeatures(t *testing.T) {
	relA, relB := "system.slice/a.service", "system.slice/b.service"
	tr := newTree(t, relA, relB)
	fs := newFakeSamples()
	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, nil, fs.read)
	flowsOf := func(rels ...string) []harvest.Flow {
		var out []harvest.Flow
		for _, rel := range rels {
			out = append(out, harvest.Flow{Key: abi.FlowKey{CgroupID: tr.ids[rel], Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 1, 1, 1)}})
		}
		return out
	}

	if got := b.Features(); len(got) != 0 {
		t.Errorf("Features before any Build = %v, want none", got)
	}

	fs.samples[tr.dir(relA)] = cgroups.Sample{HasPeak: true}
	fs.samples[tr.dir(relB)] = cgroups.Sample{HasPSI: true, HasPSICPUFull: true}
	b.Build(Input{Window: harvest.Window{EndMono: 1}, Flows: flowsOf(relA, relB)}, nil)
	want := []autonomav1.Feature{autonomav1.Feature_FEATURE_MEMORY_PEAK, autonomav1.Feature_FEATURE_PSI, autonomav1.Feature_FEATURE_PSI_CPU_FULL}
	if got := b.Features(); !slices.Equal(got, want) {
		t.Errorf("Features = %v, want %v (any sample having a capability)", got, want)
	}

	// Latched capabilities persist across narrower and empty windows.
	fs.samples[tr.dir(relB)] = cgroups.Sample{HasPSI: true}
	b.Build(Input{Window: harvest.Window{EndMono: 2}, Flows: flowsOf(relB)}, nil)
	if got := b.Features(); !slices.Equal(got, want) {
		t.Errorf("Features = %v, want latched %v", got, want)
	}

	b.Build(Input{Window: harvest.Window{EndMono: 3}}, nil)
	if got := b.Features(); !slices.Equal(got, want) {
		t.Errorf("Features of an empty window = %v, want latched %v", got, want)
	}
}

func TestBuildEmptyWindowStillYieldsOneBatch(t *testing.T) {
	tr := newTree(t)
	meta, _ := testMeta(0)
	b := NewBuilder(meta, tr.res, nil, newFakeSamples().read)
	health := &autonomav1.ReceptorSelfHealth{RingbufEventsDropped: 4}
	out := b.Build(Input{Window: harvest.Window{StartMono: 5, EndMono: 9}, Health: health}, nil)
	if len(out) != 1 {
		t.Fatalf("Build of an empty window returned %d batches, want 1 carrying the health", len(out))
	}
	if len(out[0].GetWorkloads()) != 0 || out[0].GetWindowPartCount() != 1 || !proto.Equal(out[0].GetSelfHealth(), health) {
		t.Errorf("empty batch = %v", out[0])
	}
}

// partsInvariant checks what every split window must satisfy and returns the
// parts' serialized sizes.
func partsInvariant(t *testing.T, out []*autonomav1.ReceptorTelemetryBatch, maxBytes int) {
	t.Helper()
	if len(out) == 0 {
		t.Fatal("no batches")
	}
	seen := map[uint64]bool{}
	for i, p := range out {
		if size := proto.Size(p); size > maxBytes {
			t.Errorf("part %d is %d bytes, over the %d cap", i, size, maxBytes)
		}
		if p.GetWindowPart() != uint32(i) || p.GetWindowPartCount() != uint32(len(out)) {
			t.Errorf("part %d has window_part %d of %d, want %d of %d", i, p.GetWindowPart(), p.GetWindowPartCount(), i, len(out))
		}
		if p.GetWindowStartMonoNs() != out[0].GetWindowStartMonoNs() || p.GetWindowEndMonoNs() != out[0].GetWindowEndMonoNs() {
			t.Errorf("part %d window = [%d, %d], differs from part 0", i, p.GetWindowStartMonoNs(), p.GetWindowEndMonoNs())
		}
		if seen[p.GetSequenceNo()] {
			t.Errorf("part %d repeats sequence_no %d", i, p.GetSequenceNo())
		}
		seen[p.GetSequenceNo()] = true
		if i > 0 && p.GetSequenceNo() <= out[i-1].GetSequenceNo() {
			t.Errorf("sequence_no %d after %d, want increasing", p.GetSequenceNo(), out[i-1].GetSequenceNo())
		}
	}
}

func TestBuildSplitsAtMaxBytes(t *testing.T) {
	const (
		cgroupsN = 50
		flowsN   = 2000
		maxBytes = 16 << 10
	)
	rels := make([]string, cgroupsN)
	for i := range rels {
		rels[i] = fmt.Sprintf("system.slice/unit-%02d.service", i)
	}
	tr := newTree(t, rels...)
	fs := newFakeSamples()
	for _, rel := range rels {
		fs.samples[tr.dir(rel)] = cgroups.Sample{CPUUsageUsec: 1, MemoryCurrent: 1 << 20}
	}
	meta, _ := testMeta(maxBytes)
	b := NewBuilder(meta, tr.res, nil, fs.read)

	flows := make([]harvest.Flow, flowsN)
	wantOwner := make(map[uint64]uint64, flowsN) // tx_bytes (unique) -> cgroup
	for i := range flows {
		id := tr.ids[rels[i%cgroupsN]]
		flows[i] = harvest.Flow{
			Key: abi.FlowKey{
				CgroupID: id, RemoteIP: v4(10, byte(i>>8), byte(i), 1), RemotePort: uint16(1000 + i),
				Protocol: 6, Direction: abi.DirectionEgress, Family: 2,
			},
			Metrics: abi.FlowMetrics{TxBytes: uint64(i + 1), RxBytes: 1 << 33, SrttSumUs: 123456, SrttSamples: 9},
		}
		wantOwner[uint64(i+1)] = id
	}
	in := Input{
		Window: harvest.Window{StartMono: 1_000, EndMono: 2_000},
		Flows:  flows,
		Health: &autonomav1.ReceptorSelfHealth{GrpcBatchesDropped: 1 << 40, ActiveFeatures: []autonomav1.Feature{autonomav1.Feature_FEATURE_PSI}},
	}
	b.Build(Input{Window: harvest.Window{EndMono: 1}, Flows: flows[:cgroupsN]}, nil) // baseline: later windows carry resources

	out := b.Build(in, nil)
	if len(out) < 2 {
		t.Fatalf("got %d parts, want the window split", len(out))
	}
	partsInvariant(t, out, maxBytes)

	got := map[uint64]uint64{}
	owners := map[uint64]int{} // cgroup -> part it appeared in
	for pi, p := range out {
		if p.GetSelfHealth() == nil {
			t.Errorf("part %d has no self health", pi)
		}
		for _, w := range p.GetWorkloads() {
			if prev, ok := owners[w.GetCgroupId()]; ok && prev != pi {
				t.Errorf("cgroup %d split across parts %d and %d although it fits in one", w.GetCgroupId(), prev, pi)
			}
			owners[w.GetCgroupId()] = pi
			if w.GetResources() == nil || w.GetCgroupPath() == "" {
				t.Errorf("part %d cgroup %d lost its resources or path: %v", pi, w.GetCgroupId(), w)
			}
			for _, f := range w.GetFlows() {
				if _, dup := got[f.GetTxBytes()]; dup {
					t.Errorf("flow tx_bytes=%d emitted twice", f.GetTxBytes())
				}
				got[f.GetTxBytes()] = w.GetCgroupId()
			}
		}
	}
	if len(got) != flowsN {
		t.Errorf("union has %d flows, want %d", len(got), flowsN)
	}
	for tx, owner := range wantOwner {
		if got[tx] != owner {
			t.Errorf("flow tx_bytes=%d under cgroup %d, want %d", tx, got[tx], owner)
		}
	}
}

func TestBuildSplitsOneHotWorkloadAcrossParts(t *testing.T) {
	const (
		maxBytes = 4 << 10
		flowsN   = 1000
	)
	podRel := "kubepods/pod" + testUID + "/" + testCtr
	tr := newTree(t, podRel, "system.slice/small.service")
	podID := tr.ids[podRel]
	smallID := tr.ids["system.slice/small.service"]
	pods := podmeta.Static{testUID: {Namespace: "shop", Name: "hot", ContainerNames: map[string]string{testCtr: "app"}}}
	fs := newFakeSamples()
	fs.samples[tr.dir(podRel)] = cgroups.Sample{CPUUsageUsec: 10}
	fs.samples[tr.dir("system.slice/small.service")] = cgroups.Sample{CPUUsageUsec: 10}
	meta, _ := testMeta(maxBytes)
	b := NewBuilder(meta, tr.res, pods, fs.read)

	flows := make([]harvest.Flow, 0, flowsN+1)
	for i := range flowsN {
		flows = append(flows, harvest.Flow{
			Key:     abi.FlowKey{CgroupID: podID, RemoteIP: v4(10, 0, byte(i>>8), byte(i)), RemotePort: uint16(i), Protocol: 6, Direction: abi.DirectionEgress, Family: 2},
			Metrics: abi.FlowMetrics{TxBytes: uint64(i + 1)},
		})
	}
	flows = append(flows, harvest.Flow{Key: abi.FlowKey{CgroupID: smallID, Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(7, 7, 7, 7)}, Metrics: abi.FlowMetrics{TxBytes: 5000}})
	var events []abi.PrecursorEvent
	for i := range 40 {
		events = append(events, abi.PrecursorEvent{KtimeNs: uint64(i + 1), CgroupID: podID, SignalKind: abi.SignalZeroWinLocal, Protocol: 6, Direction: abi.DirectionIngress, Family: 2, RemoteIP: v4(10, 0, 0, byte(i))})
	}

	b.Build(Input{Window: harvest.Window{EndMono: 1}, Flows: flows[:1], Events: nil}, nil) // baseline for the pod
	out := b.Build(Input{Window: harvest.Window{StartMono: 10, EndMono: 20}, Flows: flows, Events: events}, nil)
	if len(out) < 4 {
		t.Fatalf("got %d parts, want the hot workload spread over several", len(out))
	}
	partsInvariant(t, out, maxBytes)

	var podFlows []*autonomav1.FlowWindowRecord
	var podSignals []*autonomav1.PrecursorRecord
	podParts, withResources, smallSeen := 0, 0, 0
	for pi, p := range out {
		for _, w := range p.GetWorkloads() {
			switch w.GetCgroupId() {
			case podID:
				podParts++
				if w.GetNamespace() != "shop" || w.GetPodName() != "hot" || w.GetContainerName() != "app" ||
					w.GetPodUid() != testUID || w.GetCgroupPath() != "/"+podRel || w.GetContainerId() != testCtr {
					t.Errorf("part %d chunk lost its metadata: %v", pi, w)
				}
				if w.GetResources() != nil {
					withResources++
					if podParts != 1 {
						t.Errorf("resources first appear in the %dth chunk, want the first", podParts)
					}
				}
				podFlows = append(podFlows, w.GetFlows()...)
				podSignals = append(podSignals, w.GetSignals()...)
			case smallID:
				smallSeen++
			}
		}
	}
	if podParts < 2 {
		t.Fatalf("hot workload in %d parts, want it split", podParts)
	}
	if withResources != 1 {
		t.Errorf("resources repeated in %d chunks, want exactly the first", withResources)
	}
	if smallSeen != 1 {
		t.Errorf("small workload seen %d times, want once", smallSeen)
	}
	if len(podFlows) != flowsN || len(podSignals) != len(events) {
		t.Fatalf("hot workload lost records: %d flows (want %d), %d signals (want %d)", len(podFlows), flowsN, len(podSignals), len(events))
	}
	for i, f := range podFlows {
		if f.GetTxBytes() != uint64(i+1) {
			t.Fatalf("flow %d has tx_bytes %d, want %d (input order kept)", i, f.GetTxBytes(), i+1)
		}
	}
	for i, s := range podSignals {
		if s.GetMonoNs() != uint64(i+1) {
			t.Fatalf("signal %d has mono_ns %d, want %d", i, s.GetMonoNs(), i+1)
		}
	}
}

func TestBuildSequenceIsMonotonicAcrossWindows(t *testing.T) {
	rel := "system.slice/a.service"
	tr := newTree(t, rel)
	fs := newFakeSamples()
	fs.samples[tr.dir(rel)] = cgroups.Sample{}
	meta, _ := testMeta(2 << 10)
	b := NewBuilder(meta, tr.res, nil, fs.read)
	var flows []harvest.Flow
	for i := range 300 {
		flows = append(flows, harvest.Flow{Key: abi.FlowKey{CgroupID: tr.ids[rel], RemotePort: uint16(i), Protocol: 6, Direction: abi.DirectionEgress, Family: 2, RemoteIP: v4(1, 1, 1, 1)}})
	}
	var last uint64
	for w := range 3 {
		for _, p := range b.Build(Input{Window: harvest.Window{EndMono: uint64(w + 1)}, Flows: flows}, nil) {
			if p.GetSequenceNo() != last+1 {
				t.Fatalf("sequence_no %d after %d, want consecutive numbering", p.GetSequenceNo(), last)
			}
			last = p.GetSequenceNo()
		}
	}
	if last < 6 {
		t.Errorf("only %d batches over 3 windows, test did not split", last)
	}
}
