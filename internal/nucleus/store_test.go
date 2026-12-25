package nucleus

import (
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

// clock is a settable time source.
type clock struct{ t time.Time }

func newClock() *clock {
	return &clock{t: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
}

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

var (
	cloudflare = net.ParseIP("1.1.1.1").To4()
	ipv6Peer   = net.ParseIP("2001:db8::1")
)

// egressTCP is a flow window towards ip:port with the counters the tests sum.
func egressTCP(ip []byte, port uint32) *autonomav1.FlowWindowRecord {
	return &autonomav1.FlowWindowRecord{
		Direction:  autonomav1.Direction_DIRECTION_EGRESS,
		Protocol:   autonomav1.Protocol_PROTOCOL_TCP,
		RemoteIp:   ip,
		RemotePort: port,
	}
}

func snapshot(cgroup uint64, ns, pod, container string, flows ...*autonomav1.FlowWindowRecord) *autonomav1.WorkloadSnapshot {
	return &autonomav1.WorkloadSnapshot{
		CgroupId:      cgroup,
		Namespace:     ns,
		PodName:       pod,
		ContainerName: container,
		Flows:         flows,
	}
}

func batch(node string, seq uint64, ws ...*autonomav1.WorkloadSnapshot) *autonomav1.ReceptorTelemetryBatch {
	return &autonomav1.ReceptorTelemetryBatch{NodeName: node, SequenceNo: seq, Workloads: ws}
}

// only returns the single workload the store holds.
func only(t *testing.T, s *Store) WorkloadView {
	t.Helper()
	ws := s.Workloads(WorkloadFilter{})
	if len(ws) != 1 {
		t.Fatalf("store holds %d workloads, want 1: %+v", len(ws), ws)
	}
	return ws[0]
}

func TestStoreAggregates(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)
	t0 := clk.t

	first := egressTCP(cloudflare, 443)
	first.TxBytes, first.RxBytes, first.TxPackets, first.RxPackets = 100, 50, 3, 2
	first.ConnectAttempts, first.ConnectSuccesses, first.ActiveCloses = 1, 1, 1
	first.SrttSumUs, first.SrttSamples = 3000, 3
	udp := &autonomav1.FlowWindowRecord{
		Direction:  autonomav1.Direction_DIRECTION_EGRESS,
		Protocol:   autonomav1.Protocol_PROTOCOL_UDP,
		RemoteIp:   ipv6Peer,
		RemotePort: 53,
		TxBytes:    40,
	}
	s.Ingest(batch("node-a", 1, snapshot(100, "e2e", "e2e-client", "client", first, udp)))

	// The same endpoint again, now as an IPv4-mapped IPv6 address.
	clk.advance(2 * time.Second)
	second := egressTCP(net.ParseIP("1.1.1.1").To16(), 443)
	second.TxBytes, second.RxBytes, second.TxPackets, second.RxPackets = 10, 5, 1, 1
	second.ConnectAttempts, second.ConnectSuccesses, second.ConnectFailures = 2, 1, 1
	second.SrttSumUs, second.SrttSamples = 1000, 1
	s.Ingest(batch("node-a", 2, snapshot(100, "e2e", "e2e-client", "client", second)))

	w := only(t, s)
	if len(w.Endpoints) != 2 {
		t.Fatalf("got %d endpoints, want 2 (the IPv4 flow merged, the IPv6 UDP one separate): %+v", len(w.Endpoints), w.Endpoints)
	}
	// Same direction, so the protocol orders them: "TCP" < "UDP".
	tcp, udpView := w.Endpoints[0], w.Endpoints[1]

	want := EndpointView{
		Direction: "EGRESS", Protocol: "TCP", RemoteIP: "1.1.1.1", RemotePort: 443,
		TxBytes: 110, RxBytes: 55, TxPackets: 4, RxPackets: 3,
		ConnectAttempts: 3, ConnectSuccess: 2, ConnectFailures: 1, ActiveCloses: 1,
		SRTTAvgUs: 1000, // (3000 + 1000) / (3 + 1)
		FirstSeen: t0, LastSeen: t0.Add(2 * time.Second),
	}
	if tcp != want {
		t.Errorf("TCP endpoint:\n got %+v\nwant %+v", tcp, want)
	}

	if udpView.Protocol != "UDP" || udpView.RemoteIP != "2001:db8::1" || udpView.TxBytes != 40 {
		t.Errorf("UDP endpoint = %+v", udpView)
	}
	if udpView.SRTTAvgUs != 0 {
		t.Errorf("srtt_avg_us = %d without samples, want 0", udpView.SRTTAvgUs)
	}
	if !udpView.FirstSeen.Equal(t0) || !udpView.LastSeen.Equal(t0) {
		t.Errorf("UDP endpoint seen %v..%v, want both %v", udpView.FirstSeen, udpView.LastSeen, t0)
	}
	if !w.LastSeen.Equal(t0.Add(2 * time.Second)) {
		t.Errorf("workload last_seen = %v, want the second ingest", w.LastSeen)
	}
}

// The first and last seen times are nucleusd's clock, not the batch's.
func TestStoreSeenTimesAreIngestTimes(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)
	b := batch("n", 1, snapshot(1, "ns", "p", "c", egressTCP(cloudflare, 443)))
	b.BootTimeUnixNs = 1 // a receptord clock far from nucleusd's
	b.WindowEndMonoNs = 1 << 40
	s.Ingest(b)
	if got := only(t, s).Endpoints[0].FirstSeen; !got.Equal(clk.t) {
		t.Errorf("first_seen = %v, want the ingest time %v", got, clk.t)
	}
}

func TestStoreMetadataAndResources(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)

	full := snapshot(7, "e2e", "e2e-client", "client")
	full.CgroupPath = "/kubepods/pod1/c1"
	full.PodUid, full.ContainerId, full.SystemdUnit = "uid-1", "containerd://abc", "unit.service"
	full.Resources = &autonomav1.CgroupResourceDelta{
		CpuUsageDeltaUsec: 500, CpuThrottledDeltaUsec: 20, MemoryCurrentBytes: 1 << 20, PsiCpuSomeDeltaUsec: 9,
	}
	s.Ingest(batch("n", 1, full))

	// A later window with no metadata and no resources (an unresolved
	// rescan, or a later part of a split) keeps both.
	clk.advance(time.Second)
	s.Ingest(batch("n", 2, snapshot(7, "", "", "")))
	w := only(t, s)
	if w.Namespace != "e2e" || w.Pod != "e2e-client" || w.Container != "client" ||
		w.CgroupPath != "/kubepods/pod1/c1" || w.PodUID != "uid-1" || w.ContainerID != "containerd://abc" || w.SystemdUnit != "unit.service" {
		t.Errorf("metadata was lost: %+v", w)
	}
	if w.Resources == nil || w.Resources.CPUUsageDeltaUsec != 500 || w.Resources.MemoryCurrentBytes != 1<<20 {
		t.Errorf("resources = %+v, want the first window's", w.Resources)
	}

	// A new resource delta replaces the old one (it is not summed).
	next := snapshot(7, "", "", "")
	next.Resources = &autonomav1.CgroupResourceDelta{CpuUsageDeltaUsec: 30, MemoryCurrentBytes: 2 << 20}
	s.Ingest(batch("n", 3, next))
	w = only(t, s)
	if r := w.Resources; r == nil || r.CPUUsageDeltaUsec != 30 || r.MemoryCurrentBytes != 2<<20 || r.CPUThrottledDeltaUsec != 0 {
		t.Errorf("resources = %+v, want exactly the latest delta", r)
	}
}

// A window split into parts carries resources in the first part only, and
// each part's flows are separate deltas.
func TestStoreSplitWindow(t *testing.T) {
	s := NewStore(newClock().now)

	f1 := egressTCP(cloudflare, 443)
	f1.TxBytes = 10
	part0 := snapshot(7, "e2e", "p", "c", f1)
	part0.Resources = &autonomav1.CgroupResourceDelta{CpuUsageDeltaUsec: 5}
	b0 := batch("n", 1, part0)
	b0.WindowPartCount = 2

	f2 := egressTCP(cloudflare, 443)
	f2.TxBytes = 7
	f3 := egressTCP(cloudflare, 8443)
	f3.TxBytes = 1
	b1 := batch("n", 2, snapshot(7, "e2e", "p", "c", f2, f3))
	b1.WindowPart, b1.WindowPartCount = 1, 2

	s.Ingest(b0)
	s.Ingest(b1)
	w := only(t, s)
	if w.Resources == nil || w.Resources.CPUUsageDeltaUsec != 5 {
		t.Errorf("resources = %+v, want the first part's", w.Resources)
	}
	if len(w.Endpoints) != 2 || w.Endpoints[0].RemotePort != 443 || w.Endpoints[0].TxBytes != 17 || w.Endpoints[1].TxBytes != 1 {
		t.Errorf("endpoints = %+v", w.Endpoints)
	}
}

func TestStoreFilterAndEvict(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)

	s.Ingest(batch("n", 1,
		snapshot(1, "e2e", "e2e-client", "client"),
		snapshot(2, "e2e", "other", "app"),
		snapshot(3, "kube-system", "coredns", "coredns"),
	))

	names := func(f WorkloadFilter) []string {
		var got []string
		for _, w := range s.Workloads(f) {
			got = append(got, w.Pod)
		}
		return got
	}
	for _, tc := range []struct {
		name string
		f    WorkloadFilter
		want []string
	}{
		{"all", WorkloadFilter{}, []string{"e2e-client", "other", "coredns"}},
		{"namespace", WorkloadFilter{Namespace: "e2e"}, []string{"e2e-client", "other"}},
		{"namespace and pod", WorkloadFilter{Namespace: "e2e", Pod: "other"}, []string{"other"}},
		{"pod only", WorkloadFilter{Pod: "coredns"}, []string{"coredns"}},
		{"namespace and pod disagree", WorkloadFilter{Namespace: "kube-system", Pod: "other"}, nil},
		{"unknown namespace", WorkloadFilter{Namespace: "nope"}, nil},
	} {
		if got := names(tc.f); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := s.Workloads(WorkloadFilter{Namespace: "nope"}); got == nil {
		t.Error("an empty result is nil, want a non-nil slice so the JSON is []")
	}

	// Pod "e2e-client" is seen again 6 minutes in; the others are not.
	clk.advance(6 * time.Minute)
	s.Ingest(batch("n", 2, snapshot(1, "e2e", "e2e-client", "client")))

	// Exactly 10 minutes unseen is still held; one more nanosecond is not.
	clk.advance(4 * time.Minute)
	if got := names(WorkloadFilter{}); !slices.Equal(got, []string{"e2e-client", "other", "coredns"}) {
		t.Errorf("after exactly 10 minutes: %v", got)
	}
	clk.advance(time.Nanosecond)
	if got := names(WorkloadFilter{}); !slices.Equal(got, []string{"e2e-client"}) {
		t.Errorf("after 10 minutes: %v, want only the refreshed pod", got)
	}
	if n := s.WorkloadCount(); n != 1 {
		t.Errorf("WorkloadCount = %d, want 1", n)
	}

	clk.advance(10 * time.Minute)
	if n := s.WorkloadCount(); n != 0 {
		t.Errorf("WorkloadCount = %d after everything went stale, want 0", n)
	}
}

// Ingest also drops stale workloads, at most once a minute of the injected
// clock, so a store nobody reads stays bounded.
func TestStoreEvictsStaleOnIngest(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)
	held := func() []uint64 {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var ids []uint64
		for k := range s.workloads {
			ids = append(ids, k.cgroupID)
		}
		slices.Sort(ids)
		return ids
	}

	s.Ingest(batch("n", 1, snapshot(1, "ns", "a", "c"))) // T0, sweeps
	clk.advance(30 * time.Second)
	s.Ingest(batch("n", 2, snapshot(2, "ns", "b", "c"))) // T0+30s, too soon to sweep
	clk.advance(10 * time.Minute)
	// T0+10m30s sweeps: 1 is 10m30s unseen, 2 exactly 10m and still held.
	s.Ingest(batch("n", 3, snapshot(3, "ns", "c", "c")))
	if got := held(); !slices.Equal(got, []uint64{2, 3}) {
		t.Fatalf("after the sweep at 10m30s: %v, want [2 3]", got)
	}
	clk.advance(30 * time.Second)
	// T0+11m: 2 is stale, but the last sweep was only 30 s ago.
	s.Ingest(batch("n", 4, snapshot(3, "ns", "c", "c")))
	if got := held(); !slices.Equal(got, []uint64{2, 3}) {
		t.Fatalf("30 s after a sweep: %v, want [2 3] (throttled)", got)
	}
	clk.advance(30 * time.Second)
	s.Ingest(batch("n", 5, snapshot(3, "ns", "c", "c")))
	if got := held(); !slices.Equal(got, []uint64{3}) {
		t.Fatalf("a minute after the last sweep: %v, want [3]", got)
	}
	if n := s.WorkloadsEvicted(); n != 0 {
		t.Errorf("WorkloadsEvicted = %d, want 0: staleness is not the cap", n)
	}
}

// At the workload cap a new workload evicts the least recently seen one.
func TestStoreWorkloadCap(t *testing.T) {
	s := NewStore(newClock().now) // the clock never moves, so only touch order can decide
	s.maxWorkloads = 3
	ids := func() []uint64 {
		var got []uint64
		for _, w := range s.Workloads(WorkloadFilter{}) {
			got = append(got, w.CgroupID)
		}
		slices.Sort(got)
		return got
	}

	s.Ingest(batch("n", 1, snapshot(1, "ns", "a", "c"), snapshot(2, "ns", "b", "c"), snapshot(3, "ns", "c", "c")))
	if n := s.WorkloadsEvicted(); n != 0 {
		t.Fatalf("evicted %d at the cap, want 0", n)
	}
	// 1 is seen again, so 2 is the least recently seen.
	s.Ingest(batch("n", 2, snapshot(1, "ns", "a", "c")))
	s.Ingest(batch("n", 3, snapshot(4, "ns", "d", "c")))
	if got := ids(); !slices.Equal(got, []uint64{1, 3, 4}) {
		t.Errorf("workloads %v, want [1 3 4]", got)
	}
	if n := s.WorkloadsEvicted(); n != 1 {
		t.Errorf("WorkloadsEvicted = %d, want 1", n)
	}
	// A known workload is no new entry and evicts nothing.
	s.Ingest(batch("n", 4, snapshot(3, "ns", "c", "c")))
	if n := s.WorkloadsEvicted(); n != 1 {
		t.Errorf("WorkloadsEvicted = %d after a known workload, want 1", n)
	}
}

func TestStoreWorkloadKeyIsNodeAndCgroup(t *testing.T) {
	s := NewStore(newClock().now)
	a := egressTCP(cloudflare, 443)
	a.TxBytes = 1
	b := egressTCP(cloudflare, 443)
	b.TxBytes = 5
	s.Ingest(batch("node-b", 1, snapshot(5, "ns", "p", "c", b)))
	s.Ingest(batch("node-a", 1, snapshot(5, "ns", "p", "c", a)))
	s.Ingest(batch("node-a", 2, snapshot(5, "ns", "p", "c", a)))

	ws := s.Workloads(WorkloadFilter{})
	if len(ws) != 2 {
		t.Fatalf("got %d workloads, want one per node", len(ws))
	}
	// Same namespace, pod, container and cgroup id: the node breaks the tie.
	if ws[0].Node != "node-a" || ws[0].Endpoints[0].TxBytes != 2 || ws[1].Node != "node-b" || ws[1].Endpoints[0].TxBytes != 5 {
		t.Errorf("workloads = %+v", ws)
	}
}

func TestStoreSortOrder(t *testing.T) {
	s := NewStore(newClock().now)
	ingress := &autonomav1.FlowWindowRecord{
		Direction: autonomav1.Direction_DIRECTION_INGRESS, Protocol: autonomav1.Protocol_PROTOCOL_TCP,
		RemoteIp: net.ParseIP("9.9.9.9").To4(), LocalPort: 80,
	}
	udp := &autonomav1.FlowWindowRecord{
		Direction: autonomav1.Direction_DIRECTION_EGRESS, Protocol: autonomav1.Protocol_PROTOCOL_UDP,
		RemoteIp: net.ParseIP("1.1.1.1").To4(), RemotePort: 53,
	}
	s.Ingest(batch("n", 1,
		snapshot(9, "b", "p", "c"),
		snapshot(8, "a", "z", "c"),
		snapshot(7, "a", "p", "d"),
		snapshot(6, "a", "p", "c"),
		snapshot(5, "a", "p", "c", ingress, udp,
			egressTCP(net.ParseIP("1.1.1.1").To4(), 8443),
			egressTCP(net.ParseIP("1.1.1.1").To4(), 443),
			egressTCP(net.ParseIP("1.0.0.1").To4(), 443),
		),
	))

	// Cgroups 5 and 6 share namespace, pod and container, so the cgroup id
	// orders them.
	got := s.Workloads(WorkloadFilter{})
	var ids []uint64
	for _, w := range got {
		ids = append(ids, w.CgroupID)
	}
	if want := []uint64{5, 6, 7, 8, 9}; !slices.Equal(ids, want) {
		t.Errorf("workload cgroup ids %v, want %v (namespace, pod, container, cgroup id)", ids, want)
	}

	var eps []string
	for _, e := range got[0].Endpoints {
		eps = append(eps, e.Direction+"/"+e.Protocol+"/"+e.RemoteIP+":"+strconv.Itoa(int(e.RemotePort))+":"+strconv.Itoa(int(e.LocalPort)))
	}
	want := []string{
		"EGRESS/TCP/1.0.0.1:443:0",
		"EGRESS/TCP/1.1.1.1:443:0",
		"EGRESS/TCP/1.1.1.1:8443:0",
		"EGRESS/UDP/1.1.1.1:53:0",
		"INGRESS/TCP/9.9.9.9:0:80",
	}
	if !slices.Equal(eps, want) {
		t.Errorf("endpoints %v, want %v", eps, want)
	}
}

func TestStoreSignals(t *testing.T) {
	s := NewStore(newClock().now)
	const boot = 1_800_000_000_000_000_000 // unix ns

	var sigs []*autonomav1.PrecursorRecord
	for i := uint32(0); i < 40; i++ {
		sigs = append(sigs, &autonomav1.PrecursorRecord{
			MonoNs:     uint64(i) * 1_000_000_000,
			Kind:       autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE,
			Direction:  autonomav1.Direction_DIRECTION_EGRESS,
			Protocol:   autonomav1.Protocol_PROTOCOL_TCP,
			RemoteIp:   net.ParseIP("10.43.0.10").To4(),
			RemotePort: 5432,
			ReasonCode: i,
		})
	}
	ws := snapshot(1, "e2e", "p", "c")
	ws.Signals = sigs[:30]
	b := batch("n", 1, ws)
	b.BootTimeUnixNs = boot
	s.Ingest(b)

	ws2 := snapshot(1, "e2e", "p", "c")
	ws2.Signals = sigs[30:]
	b2 := batch("n", 2, ws2)
	b2.BootTimeUnixNs = boot
	s.Ingest(b2)

	got := only(t, s).Signals
	if len(got) != 32 {
		t.Fatalf("got %d signals, want the last 32", len(got))
	}
	for i, sg := range got {
		if sg.ReasonCode != uint32(8+i) {
			t.Fatalf("signal %d has reason_code %d, want %d (oldest first)", i, sg.ReasonCode, 8+i)
		}
	}
	first := got[0]
	if first.Kind != "CONNECT_FAILURE" || first.RemoteIP != "10.43.0.10" || first.RemotePort != 5432 ||
		first.Direction != "EGRESS" || first.Protocol != "TCP" {
		t.Errorf("signal = %+v", first)
	}
	if want := time.Unix(0, boot+8_000_000_000).UTC(); !first.Time.Equal(want) {
		t.Errorf("signal time = %v, want boot time + mono_ns = %v", first.Time, want)
	}
}

func TestStoreSignalKindNames(t *testing.T) {
	for kind, want := range map[autonomav1.SignalKind]string{
		autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_LOCAL:  "ZERO_WINDOW_LOCAL",
		autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_REMOTE: "ZERO_WINDOW_REMOTE",
		autonomav1.SignalKind_SIGNAL_SKB_DROP:           "SKB_DROP",
		autonomav1.SignalKind_SIGNAL_LISTEN_OVERFLOW:    "LISTEN_OVERFLOW",
		autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE:    "CONNECT_FAILURE",
	} {
		if got := signalKindName(kind); got != want {
			t.Errorf("signalKindName(%v) = %q, want %q", kind, got, want)
		}
	}
}

func TestStoreEndpointCap(t *testing.T) {
	s := NewStore(newClock().now) // the clock never moves, so only touch order can decide
	s.maxEndpoints = 3
	ports := func() []uint32 {
		var got []uint32
		for _, e := range only(t, s).Endpoints {
			got = append(got, e.RemotePort)
		}
		return got
	}

	s.Ingest(batch("n", 1, snapshot(1, "ns", "p", "c", egressTCP(cloudflare, 1), egressTCP(cloudflare, 2), egressTCP(cloudflare, 3))))
	if s.EndpointsEvicted() != 0 {
		t.Fatalf("evicted %d below the cap", s.EndpointsEvicted())
	}

	// Port 1 is seen again, so port 2 is the least recently seen.
	s.Ingest(batch("n", 2, snapshot(1, "ns", "p", "c", egressTCP(cloudflare, 1))))
	s.Ingest(batch("n", 3, snapshot(1, "ns", "p", "c", egressTCP(cloudflare, 4))))
	if got := ports(); !slices.Equal(got, []uint32{1, 3, 4}) {
		t.Errorf("endpoint ports %v, want [1 3 4]", got)
	}
	if s.EndpointsEvicted() != 1 {
		t.Errorf("EndpointsEvicted = %d, want 1", s.EndpointsEvicted())
	}

	// Another workload has its own cap.
	s.Ingest(batch("n", 4, snapshot(2, "ns", "q", "c", egressTCP(cloudflare, 1), egressTCP(cloudflare, 2), egressTCP(cloudflare, 3))))
	if s.EndpointsEvicted() != 1 {
		t.Errorf("EndpointsEvicted = %d after filling a second workload, want still 1", s.EndpointsEvicted())
	}
}

func TestStoreNodes(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)
	t0 := clk.t

	b1 := batch("node-b", 1)
	b1.ReceptordVersion, b1.KernelRelease = "v1", "6.8.0"
	b1.SelfHealth = &autonomav1.ReceptorSelfHealth{
		RingbufEventsDropped: 5, GrpcBatchesDropped: 1, ActiveFlowEntries: 10, TrackedCgroups: 4,
		FlowMapCapacity: 65536,
		ActiveFeatures:  []autonomav1.Feature{autonomav1.Feature_FEATURE_PSI, autonomav1.Feature_FEATURE_MEMORY_PEAK},
	}
	s.Ingest(b1)

	clk.advance(time.Second)
	b2 := batch("node-b", 2)
	b2.ReceptordVersion, b2.KernelRelease = "v1", "6.8.0"
	b2.SelfHealth = &autonomav1.ReceptorSelfHealth{RingbufEventsDropped: 7, GrpcBatchesDropped: 3, ActiveFlowEntries: 12, TrackedCgroups: 4}
	s.Ingest(b2)

	clk.advance(time.Second)
	s.Ingest(batch("node-b", 3)) // no self-health: the latest stays
	s.Ingest(batch("node-a", 1))

	nodes := s.Nodes()
	if len(nodes) != 2 || nodes[0].Node != "node-a" || nodes[1].Node != "node-b" {
		t.Fatalf("nodes = %+v, want node-a and node-b in that order", nodes)
	}
	if nodes[0].SelfHealth != nil {
		t.Errorf("node-a self_health = %+v, want nil before it reported any", nodes[0].SelfHealth)
	}
	b := nodes[1]
	if b.ReceptordVer != "v1" || b.KernelRelease != "6.8.0" || b.Batches != 3 {
		t.Errorf("node-b = %+v", b)
	}
	if !b.LastSeen.Equal(t0.Add(2 * time.Second)) {
		t.Errorf("last_seen = %v", b.LastSeen)
	}
	h := b.SelfHealth
	if h == nil || h.RingbufEventsDropped != 7 || h.GRPCBatchesDropped != 3 || h.ActiveFlowEntries != 12 || h.TrackedCgroups != 4 {
		t.Errorf("self_health = %+v, want the latest values, not their sums", h)
	}
	if h != nil && len(h.ActiveFeatures) != 0 {
		t.Errorf("active_features = %v, want the latest (none)", h.ActiveFeatures)
	}

	// The first report's feature names.
	got := newSelfHealthView(b1.SelfHealth).ActiveFeatures
	if !slices.Equal(got, []string{"PSI", "MEMORY_PEAK"}) {
		t.Errorf("feature names = %v", got)
	}
}

func TestStoreIngestNil(t *testing.T) {
	s := NewStore(newClock().now)
	s.Ingest(nil)
	if len(s.Nodes()) != 0 {
		t.Error("a nil batch created a node")
	}

	// Nil WorkloadSnapshot entries inside a batch are skipped safely.
	s.Ingest(batch("node-a", 1, nil, snapshot(10, "ns", "p", "c"), nil))
	if w := only(t, s); w.CgroupID != 10 {
		t.Errorf("workload = %+v, want only cgroup 10", w)
	}
}

func TestStoreCgroupIDReuseResetsWorkload(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)

	oldFlow := egressTCP(cloudflare, 443)
	oldFlow.TxBytes = 100
	oldWS := snapshot(42, "old-ns", "old-pod", "old-ctr", oldFlow)
	oldWS.CgroupPath = "/kubepods/burstable/pod-old/ctr-old"
	oldWS.PodUid = "uid-old"
	oldWS.ContainerId = "ctr-old-id"
	oldWS.Resources = &autonomav1.CgroupResourceDelta{CpuUsageDeltaUsec: 500, MemoryCurrentBytes: 1 << 20}
	oldWS.Signals = []*autonomav1.PrecursorRecord{{
		MonoNs: 100, Kind: autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE, ReasonCode: 111,
	}}
	s.Ingest(batch("node-a", 1, oldWS))

	// Reuse cgroup_id 42 for a new workload at a different cgroup_path.
	clk.advance(5 * time.Second)
	newFlow := egressTCP(ipv6Peer, 53)
	newFlow.TxBytes = 25
	newWS := &autonomav1.WorkloadSnapshot{
		CgroupId:    42,
		CgroupPath:  "/system.slice/new.service",
		SystemdUnit: "new.service",
		Flows:       []*autonomav1.FlowWindowRecord{newFlow},
		Signals: []*autonomav1.PrecursorRecord{{
			MonoNs: 200, Kind: autonomav1.SignalKind_SIGNAL_SKB_DROP, ReasonCode: 7,
		}},
	}
	s.Ingest(batch("node-a", 2, newWS))

	w := only(t, s)
	if w.CgroupPath != "/system.slice/new.service" || w.SystemdUnit != "new.service" {
		t.Errorf("new identity = %+v", w)
	}
	if w.Namespace != "" || w.Pod != "" || w.PodUID != "" || w.Container != "" || w.ContainerID != "" {
		t.Errorf("stale pod metadata leaked across cgroup_id reuse: %+v", w)
	}
	if w.Resources != nil {
		t.Errorf("stale resources leaked across cgroup_id reuse: %+v", w.Resources)
	}
	if len(w.Endpoints) != 1 || w.Endpoints[0].RemoteIP != "2001:db8::1" || w.Endpoints[0].TxBytes != 25 {
		t.Errorf("endpoints = %+v, want only new endpoint", w.Endpoints)
	}
	if len(w.Signals) != 1 || w.Signals[0].Kind != "SKB_DROP" || w.Signals[0].ReasonCode != 7 {
		t.Errorf("signals = %+v, want only new signal", w.Signals)
	}
}
