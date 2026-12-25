package nucleus

import (
	"context"
	"database/sql"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

func TestPersistenceRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	clk := newClock()
	t0 := clk.t

	s1 := NewStore(clk.now)

	// High-bit cgroup_id verifies lossless signed-int64 bit storage in SQLite.
	const highCgroupID uint64 = (1 << 63) + 42

	b1 := &autonomav1.ReceptorTelemetryBatch{
		NodeName:         "node-a",
		SequenceNo:       1,
		ReceptordVersion: "v0.1.0",
		KernelRelease:    "6.8.0-test",
		BootTimeUnixNs:   uint64(t0.Add(-time.Hour).UnixNano()),
		SelfHealth: &autonomav1.ReceptorSelfHealth{
			RingbufEventsDropped:       3,
			GrpcBatchesDropped:         1,
			ActiveFlowEntries:          12,
			TrackedCgroups:             2,
			SkbEventsFiltered:          99,
			SockCtxMisses:              4,
			PrecursorEventsRatelimited: 2,
			FlowMapCapacity:            65536,
			ActiveFeatures: []autonomav1.Feature{
				autonomav1.Feature_FEATURE_SKB_DROP_REASON,
				autonomav1.Feature_FEATURE_PSI,
			},
		},
		Workloads: []*autonomav1.WorkloadSnapshot{
			{
				CgroupId:      highCgroupID,
				CgroupPath:    "/kubepods/pod-a/c1",
				Namespace:     "prod",
				PodUid:        "uid-a",
				PodName:       "api-0",
				ContainerName: "api",
				ContainerId:   "containerd://aaa",
				Resources: &autonomav1.CgroupResourceDelta{
					CpuUsageDeltaUsec:        5000,
					CpuThrottledDeltaUsec:    200,
					CpuNrThrottledDelta:      2,
					MemoryCurrentBytes:       1 << 24,
					MemoryPeakBytes:          1 << 25,
					MemoryHighEventsDelta:    1,
					MemoryOomEventsDelta:     0,
					MemoryMaxEventsDelta:     2,
					MemoryOomKillEventsDelta: 0,
					PsiCpuSomeDeltaUsec:      10,
					PsiCpuFullDeltaUsec:      5,
					PsiMemSomeDeltaUsec:      20,
					PsiMemFullDeltaUsec:      7,
					PsiIoSomeDeltaUsec:       30,
					PsiIoFullDeltaUsec:       9,
				},
				Flows: []*autonomav1.FlowWindowRecord{
					{
						Direction:        autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:         autonomav1.Protocol_PROTOCOL_TCP,
						RemoteIp:         net.ParseIP("10.0.0.5").To4(),
						RemotePort:       5432,
						LocalPort:        41000,
						TxBytes:          1024,
						RxBytes:          2048,
						TxPackets:        10,
						RxPackets:        12,
						ConnectAttempts:  2,
						ConnectSuccesses: 1,
						ConnectFailures:  1,
						ActiveCloses:     1,
						Retransmits:      3,
						SrttSumUs:        6000,
						SrttSamples:      3,
					},
				},
				Signals: []*autonomav1.PrecursorRecord{
					{
						Kind:       autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_REMOTE,
						RemoteIp:   net.ParseIP("10.0.0.5").To4(),
						RemotePort: 5432,
						ReasonCode: 7,
						MonoNs:     uint64((30 * time.Minute).Nanoseconds()),
						Direction:  autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:   autonomav1.Protocol_PROTOCOL_TCP,
						LocalPort:  41000,
					},
					{
						Kind:       autonomav1.SignalKind_SIGNAL_SKB_DROP,
						RemoteIp:   net.ParseIP("2001:db8::9"),
						RemotePort: 443,
						ReasonCode: 42,
						MonoNs:     uint64((31 * time.Minute).Nanoseconds()),
						Direction:  autonomav1.Direction_DIRECTION_INGRESS,
						Protocol:   autonomav1.Protocol_PROTOCOL_UDP,
						LocalPort:  8443,
					},
				},
			},
		},
	}
	s1.Ingest(b1)

	clk.advance(5 * time.Second)
	// Second batch on node-a updates existing endpoint (verifies srtt_sum_us/samples merge across restart too).
	s1.Ingest(&autonomav1.ReceptorTelemetryBatch{
		NodeName:   "node-a",
		SequenceNo: 2,
		Workloads: []*autonomav1.WorkloadSnapshot{
			{
				CgroupId: highCgroupID,
				Flows: []*autonomav1.FlowWindowRecord{
					{
						Direction:   autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:    autonomav1.Protocol_PROTOCOL_TCP,
						RemoteIp:    net.ParseIP("10.0.0.5").To4(),
						RemotePort:  5432,
						LocalPort:   41000,
						TxBytes:     256,
						Retransmits: 2,
						SrttSumUs:   2000,
						SrttSamples: 1,
					},
				},
			},
		},
	})

	// Second node with systemd workload and nil resources/health.
	s1.Ingest(&autonomav1.ReceptorTelemetryBatch{
		NodeName:         "node-b",
		SequenceNo:       1,
		ReceptordVersion: "v0.1.0",
		KernelRelease:    "6.11.0-test",
		Workloads: []*autonomav1.WorkloadSnapshot{
			{
				CgroupId:    77,
				CgroupPath:  "/system.slice/sshd.service",
				SystemdUnit: "sshd.service",
			},
		},
	})

	p1, err := OpenPersistence(dir)
	if err != nil {
		t.Fatalf("OpenPersistence: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat data dir: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("data dir perm = %o, want 0700", perm)
	}

	if err := p1.Sync(s1); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if err := p1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Closing twice is a safe no-op.
	if err := p1.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	wantNodes := s1.Nodes()
	wantWorkloads := s1.Workloads(WorkloadFilter{})
	wantClock := s1.clock

	// Reopen into a fresh Store.
	s2 := NewStore(clk.now)
	p2, err := OpenPersistence(dir)
	if err != nil {
		t.Fatalf("reopen Persistence: %v", err)
	}
	defer p2.Close()
	if err := p2.LoadInto(s2); err != nil {
		t.Fatalf("LoadInto: %v", err)
	}

	if gotNodes := s2.Nodes(); !reflect.DeepEqual(gotNodes, wantNodes) {
		t.Errorf("Nodes mismatch:\n got %+v\nwant %+v", gotNodes, wantNodes)
	}
	if gotWorkloads := s2.Workloads(WorkloadFilter{}); !reflect.DeepEqual(gotWorkloads, wantWorkloads) {
		t.Errorf("Workloads mismatch:\n got %+v\nwant %+v", gotWorkloads, wantWorkloads)
	}
	if s2.clock != wantClock {
		t.Errorf("clock = %d, want %d", s2.clock, wantClock)
	}

	// Verify raw SRTT sum/samples survived so subsequent batches average correctly.
	clk.advance(5 * time.Second)
	s2.Ingest(&autonomav1.ReceptorTelemetryBatch{
		NodeName:   "node-a",
		SequenceNo: 3,
		Workloads: []*autonomav1.WorkloadSnapshot{
			{
				CgroupId: highCgroupID,
				Flows: []*autonomav1.FlowWindowRecord{
					{
						Direction:   autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:    autonomav1.Protocol_PROTOCOL_TCP,
						RemoteIp:    net.ParseIP("10.0.0.5").To4(),
						RemotePort:  5432,
						LocalPort:   41000,
						SrttSumUs:   4000,
						SrttSamples: 4,
					},
				},
			},
		},
	})
	ws := s2.Workloads(WorkloadFilter{Namespace: "prod"})
	if len(ws) != 1 || len(ws[0].Endpoints) != 1 {
		t.Fatalf("unexpected prod workloads after post-restart ingest: %+v", ws)
	}
	// (6000 + 2000 + 4000) / (3 + 1 + 4) = 12000 / 8 = 1500
	if got := ws[0].Endpoints[0].SRTTAvgUs; got != 1500 {
		t.Errorf("post-restart SRTTAvgUs = %d, want 1500", got)
	}
}

func TestPersistenceEvictionAndTTLPruning(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	const ttl = 2 * time.Minute

	s1 := NewStore(clk.now, WithWorkloadTTL(ttl))
	s1.maxWorkloads = 2

	p1, err := OpenPersistence(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Ingest w1 (oldest), w2 (newer).
	s1.Ingest(batch("node-a", 1, snapshot(1, "ns", "p1", "c1", egressTCP(cloudflare, 443))))
	clk.advance(30 * time.Second)
	s1.Ingest(batch("node-a", 2, snapshot(2, "ns", "p2", "c2", egressTCP(cloudflare, 80))))
	if err := p1.Sync(s1); err != nil {
		t.Fatal(err)
	}

	// Ingest w3 -> evicts w1 due to maxWorkloads=2.
	clk.advance(30 * time.Second)
	s1.Ingest(batch("node-a", 3, snapshot(3, "ns", "p3", "c3", egressTCP(cloudflare, 8443))))
	if err := p1.Sync(s1); err != nil {
		t.Fatal(err)
	}
	assertRowCount(t, p1.db, "workloads", 2)
	assertRowCount(t, p1.db, "endpoints", 2)

	// Advance past w2's TTL (w2 seen at t+30s, now t+2m40s -> 2m10s old > 2m),
	// while w3 stays fresh (w3 seen at t+60s -> 1m40s old <= 2m).
	clk.advance(100 * time.Second)
	if err := p1.Sync(s1); err != nil {
		t.Fatal(err)
	}
	assertRowCount(t, p1.db, "workloads", 1)
	assertRowCount(t, p1.db, "endpoints", 1)
	if err := p1.Close(); err != nil {
		t.Fatal(err)
	}

	// Advance further so w3 is also expired on disk before restart.
	clk.advance(time.Minute)
	s2 := NewStore(clk.now, WithWorkloadTTL(ttl))
	p2, err := OpenPersistence(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	if err := p2.LoadInto(s2); err != nil {
		t.Fatal(err)
	}
	if got := s2.WorkloadCount(); got != 0 {
		t.Errorf("hydrated WorkloadCount = %d, want 0 (expired)", got)
	}
	// Next Sync prunes the skipped stale row from SQLite.
	if err := p2.Sync(s2); err != nil {
		t.Fatal(err)
	}
	assertRowCount(t, p2.db, "workloads", 0)
	assertRowCount(t, p2.db, "endpoints", 0)
}

func TestPersistenceIdleNoOp(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := NewStore(clk.now)

	p, err := OpenPersistence(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// Empty idle store performs zero commits.
	if err := p.Sync(s); err != nil {
		t.Fatal(err)
	}
	if p.syncsCommitted != 0 {
		t.Fatalf("empty idle syncsCommitted = %d, want 0", p.syncsCommitted)
	}

	// One ingest -> one commit.
	s.Ingest(batch("node-a", 1, snapshot(10, "ns", "p", "c", egressTCP(cloudflare, 443))))
	if err := p.Sync(s); err != nil {
		t.Fatal(err)
	}
	if p.syncsCommitted != 1 {
		t.Fatalf("after 1 ingest syncsCommitted = %d, want 1", p.syncsCommitted)
	}

	// Repeated reads and syncs without mutation perform zero writes.
	_ = s.Workloads(WorkloadFilter{})
	_ = s.Nodes()
	for range 5 {
		if err := p.Sync(s); err != nil {
			t.Fatal(err)
		}
	}
	if p.syncsCommitted != 1 {
		t.Fatalf("idle syncsCommitted = %d, want 1 (no extra writes)", p.syncsCommitted)
	}

	// Verify reopen + LoadInto + Sync on an idle store also performs zero writes.
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore(clk.now)
	p2, err := OpenPersistence(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	if err := p2.LoadInto(s2); err != nil {
		t.Fatal(err)
	}
	if err := p2.Sync(s2); err != nil {
		t.Fatal(err)
	}
	if p2.syncsCommitted != 0 {
		t.Fatalf("post-restart idle syncsCommitted = %d, want 0", p2.syncsCommitted)
	}
}

func TestPersistenceMaintenanceAndPragmas(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := NewStore(clk.now)

	p, err := OpenPersistence(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	var journalMode string
	if err := p.db.QueryRow(`PRAGMA journal_mode;`).Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if journalMode != "wal" {
		t.Errorf("journal_mode = %q, want wal", journalMode)
	}

	var autoVacuum int
	if err := p.db.QueryRow(`PRAGMA auto_vacuum;`).Scan(&autoVacuum); err != nil {
		t.Fatal(err)
	}
	if autoVacuum != 2 { // 2 = INCREMENTAL
		t.Errorf("auto_vacuum = %d, want 2 (INCREMENTAL)", autoVacuum)
	}

	var tempStore int
	if err := p.db.QueryRow(`PRAGMA temp_store;`).Scan(&tempStore); err != nil {
		t.Fatal(err)
	}
	if tempStore != 2 { // 2 = MEMORY
		t.Errorf("temp_store = %d, want 2 (MEMORY)", tempStore)
	}

	// Trigger periodic checkpoint & vacuum after maintenanceEvery committed syncs.
	for i := uint64(1); i <= maintenanceEvery; i++ {
		s.Ingest(batch("node-a", i, snapshot(10, "ns", "p", "c", egressTCP(cloudflare, 443))))
		if err := p.Sync(s); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
	}
	if p.checkpointsCompleted != 1 {
		t.Errorf("checkpointsCompleted = %d, want 1", p.checkpointsCompleted)
	}

	// Background Run exits cleanly on context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Run(ctx, s, 10*time.Millisecond, nil)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not exit after context cancellation")
	}
}

func assertRowCount(t *testing.T, db *sql.DB, table string, want int) {
	t.Helper()
	var got int
	if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&got); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	if got != want {
		t.Errorf("%s row count = %d, want %d", table, got, want)
	}
}
