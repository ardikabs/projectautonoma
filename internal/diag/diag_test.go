package diag

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestServerSocketPermissionsStaleCleanupAndReadOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested-run")
	sock := filepath.Join(dir, "receptord.sock")

	// Pre-create a stale socket to verify cleanup on ListenAndServe.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// Close the listener without removing the file by keeping a UnixConn or
	// using a symlink? On Unix net.UnixListener removes the file on Close by
	// default unless SetUnlinkOnClose(false) is called!
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = staleLn.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("expected stale socket to remain: %v", err)
	}

	state := NewState(StaticInfo{
		Version:         "v0.1.0-test",
		NodeName:        "node-1",
		KernelRelease:   "6.8.0",
		FlowMapCapacity: 32768,
		LoadedPrograms:  []string{"tcp_probe", "inet_sock_set_state"},
		SkippedPrograms: []string{"udp_recv"},
		InitialFeatures: []autonomav1.Feature{autonomav1.Feature_FEATURE_SKB_DROP_REASON},
	})

	srv, err := ListenAndServe(sock, state, discardLogger())
	if err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
	defer srv.Close()

	// Verify directory is 0700 and socket is 0600.
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("socket dir perm = %04o, want 0700", perm)
	}
	sockInfo, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		t.Errorf("path is not a Unix socket: %v", sockInfo.Mode())
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("socket perm = %04o, want 0600", perm)
	}

	// Verify non-GET methods are rejected with 405 and unknown paths return 404.
	client := NewClient(sock)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req, err := http.NewRequest(method, "http://receptord.local/v1/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s /v1/health: %v", method, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s /v1/health status = %d, want 405", method, resp.StatusCode)
		}
		if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
			t.Errorf("%s Allow header = %q, want GET", method, allow)
		}
	}

	req404, _ := http.NewRequest(http.MethodGet, "http://receptord.local/v1/unknown", nil)
	resp404, err := client.httpClient.Do(req404)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Errorf("GET /v1/unknown status = %d, want 404", resp404.StatusCode)
	}

	// Close removes the socket file and is idempotent.
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("socket file still exists after Close: %v", err)
	}
}

func TestServerRefusesRegularFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := NewState(StaticInfo{})
	if _, err := ListenAndServe(file, state, discardLogger()); err == nil {
		t.Fatal("ListenAndServe succeeded on an existing regular file, want error")
	}
	// File must still be intact.
	if data, err := os.ReadFile(file); err != nil || string(data) != "keep" {
		t.Errorf("existing file was modified: %q, %v", string(data), err)
	}
}

func TestServerRefusesActiveSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "active.sock")
	state1 := NewState(StaticInfo{NodeName: "primary-node"})
	srv1, err := ListenAndServe(sock, state1, discardLogger())
	if err != nil {
		t.Fatalf("primary ListenAndServe: %v", err)
	}
	defer srv1.Close()

	state2 := NewState(StaticInfo{NodeName: "hijack-node"})
	srv2, err := ListenAndServe(sock, state2, discardLogger())
	if err == nil {
		_ = srv2.Close()
		t.Fatal("second ListenAndServe on active socket succeeded, want error")
	}
	if !strings.Contains(err.Error(), "already in use") {
		t.Errorf("second ListenAndServe error = %q, want it to contain %q", err.Error(), "already in use")
	}

	// Primary server must remain intact and continue serving requests.
	client := NewClient(sock)
	h, err := client.Health(context.Background())
	if err != nil {
		t.Fatalf("primary Health after rejected second bind: %v", err)
	}
	if h.NodeName != "primary-node" {
		t.Errorf("NodeName = %q, want primary-node", h.NodeName)
	}
}

func TestEndpointsAndSplitBatchReassembly(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "receptord.sock")
	state := NewState(StaticInfo{
		Version:         "v0.1.0",
		NodeName:        "worker-01",
		KernelRelease:   "6.6.12",
		FlowMapCapacity: 1000,
		LoadedPrograms:  []string{"tcp_probe", "inet_sock_set_state"},
		SkippedPrograms: []string{"udp_sendmsg"},
		InitialFeatures: []autonomav1.Feature{autonomav1.Feature_FEATURE_SKB_DROP_REASON},
	})
	srv, err := ListenAndServe(sock, state, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client := NewClient(sock)
	ctx := context.Background()

	// Initial state before any harvest tick.
	h0, err := client.Health(ctx)
	if err != nil {
		t.Fatalf("initial Health: %v", err)
	}
	if h0.NodeName != "worker-01" || h0.FlowMap.Capacity != 1000 || h0.HarvestWindows != 0 {
		t.Errorf("initial Health = %+v", h0)
	}
	f0, err := client.Features(ctx)
	if err != nil {
		t.Fatalf("initial Features: %v", err)
	}
	if !slices.Equal(f0.ActiveFeatures, []string{"FEATURE_SKB_DROP_REASON"}) {
		t.Errorf("initial ActiveFeatures = %v", f0.ActiveFeatures)
	}
	if !slices.Equal(f0.LoadedPrograms, []string{"inet_sock_set_state", "tcp_probe"}) {
		t.Errorf("LoadedPrograms = %v", f0.LoadedPrograms)
	}

	// Simulate a split harvest window where workload 100 is split across two parts.
	health := &autonomav1.ReceptorSelfHealth{
		RingbufEventsDropped:       2,
		GrpcBatchesDropped:         3,
		ActiveFlowEntries:          250,
		TrackedCgroups:             2,
		SkbEventsFiltered:          99,
		SockCtxMisses:              1,
		PrecursorEventsRatelimited: 4,
		FlowMapCapacity:            1000,
		ActiveFeatures: []autonomav1.Feature{
			autonomav1.Feature_FEATURE_PSI,
			autonomav1.Feature_FEATURE_MEMORY_PEAK,
		},
	}
	part0 := &autonomav1.ReceptorTelemetryBatch{
		BootTimeUnixNs:    1_700_000_000_000_000_000,
		WindowStartMonoNs: 1000,
		WindowEndMonoNs:   2000,
		SelfHealth:        health,
		WindowPart:        0,
		WindowPartCount:   2,
		Workloads: []*autonomav1.WorkloadSnapshot{
			{
				CgroupId:      100,
				CgroupPath:    "/kubepods/burstable/pod1/c1",
				Namespace:     "shop",
				PodName:       "cart-0",
				ContainerName: "app",
				Resources: &autonomav1.CgroupResourceDelta{
					SampleMonoNs:       2000,
					CpuUsageDeltaUsec:  5000,
					MemoryCurrentBytes: 64 << 20,
				},
				Flows: []*autonomav1.FlowWindowRecord{
					{
						Direction:  autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:   autonomav1.Protocol_PROTOCOL_TCP,
						Family:     autonomav1.Family_FAMILY_IPV4,
						RemoteIp:   []byte{10, 0, 0, 5},
						RemotePort: 5432,
						TxBytes:    1200,
						RxBytes:    3400,
					},
				},
			},
		},
	}
	part1 := &autonomav1.ReceptorTelemetryBatch{
		BootTimeUnixNs:    1_700_000_000_000_000_000,
		WindowStartMonoNs: 1000,
		WindowEndMonoNs:   2000,
		SelfHealth:        health,
		WindowPart:        1,
		WindowPartCount:   2,
		Workloads: []*autonomav1.WorkloadSnapshot{
			{
				CgroupId:      100,
				CgroupPath:    "/kubepods/burstable/pod1/c1",
				Namespace:     "shop",
				PodName:       "cart-0",
				ContainerName: "app",
				Flows: []*autonomav1.FlowWindowRecord{
					{
						Direction:  autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:   autonomav1.Protocol_PROTOCOL_UDP,
						Family:     autonomav1.Family_FAMILY_IPV6,
						RemoteIp:   []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
						RemotePort: 53,
						TxBytes:    64,
					},
				},
				Signals: []*autonomav1.PrecursorRecord{
					{
						MonoNs:     1500,
						Kind:       autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE,
						Direction:  autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:   autonomav1.Protocol_PROTOCOL_TCP,
						Family:     autonomav1.Family_FAMILY_IPV4,
						RemoteIp:   []byte{10, 0, 0, 5},
						RemotePort: 5432,
						LocalPort:  41234,
						ReasonCode: 111,
					},
				},
			},
			{
				CgroupId: 0,
				Signals: []*autonomav1.PrecursorRecord{
					{
						MonoNs:     1600,
						Kind:       autonomav1.SignalKind_SIGNAL_SKB_DROP,
						ReasonCode: 42,
					},
				},
			},
		},
	}

	ts := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	state.Update(WindowUpdate{
		HarvestTime:   ts,
		FlushInterval: 500 * time.Millisecond,
		DrainPath:     "batch",
		Batches:       []*autonomav1.ReceptorTelemetryBatch{part0, part1},
	})

	h, err := client.Health(ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if h.HarvestWindows != 1 || h.DrainPath != "batch" || h.FlushIntervalMs != 500 || h.TrackedCgroups != 2 {
		t.Errorf("Health = %+v", h)
	}
	if h.FlowMap.ActiveEntries != 250 || h.FlowMap.Capacity != 1000 || h.FlowMap.Utilization != 0.25 {
		t.Errorf("FlowMap = %+v, want 250/1000 (0.25)", h.FlowMap)
	}
	if h.LostEvents.RingbufEventsDropped != 2 || h.LostEvents.GrpcBatchesDropped != 3 ||
		h.LostEvents.SkbEventsFiltered != 99 || h.LostEvents.SockCtxMisses != 1 ||
		h.LostEvents.PrecursorEventsRatelimited != 4 {
		t.Errorf("LostEvents = %+v", h.LostEvents)
	}
	if h.LastHarvestTime != ts.Format(time.RFC3339Nano) {
		t.Errorf("LastHarvestTime = %q, want %q", h.LastHarvestTime, ts.Format(time.RFC3339Nano))
	}

	feats, err := client.Features(ctx)
	if err != nil {
		t.Fatalf("Features: %v", err)
	}
	wantFeats := []string{"FEATURE_MEMORY_PEAK", "FEATURE_PSI"}
	if !slices.Equal(feats.ActiveFeatures, wantFeats) {
		t.Errorf("ActiveFeatures = %v, want %v", feats.ActiveFeatures, wantFeats)
	}

	fl, err := client.Flows(ctx)
	if err != nil {
		t.Fatalf("Flows: %v", err)
	}
	if len(fl.Workloads) != 2 {
		t.Fatalf("Workloads len = %d, want 2 (node scope 0 and reassembled cgroup 100)", len(fl.Workloads))
	}
	if fl.Workloads[0].CgroupID != 0 || len(fl.Workloads[0].Signals) != 1 || fl.Workloads[0].Signals[0].Kind != "SKB_DROP" {
		t.Errorf("node workload = %+v", fl.Workloads[0])
	}
	w100 := fl.Workloads[1]
	if w100.CgroupID != 100 || w100.Namespace != "shop" || w100.Resources == nil || w100.Resources.CPUUsageDeltaUsec != 5000 {
		t.Errorf("workload 100 header/resources = %+v", w100)
	}
	if len(w100.Flows) != 2 || w100.Flows[0].RemoteIP != "10.0.0.5" || w100.Flows[1].RemoteIP != "::1" {
		t.Errorf("workload 100 flows = %+v", w100.Flows)
	}
	if len(w100.Signals) != 1 || w100.Signals[0].Kind != "CONNECT_FAILURE" || w100.Signals[0].ReasonCode != 111 {
		t.Errorf("workload 100 signals = %+v", w100.Signals)
	}
}

func TestConcurrentUpdatesAndReads(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "receptord.sock")
	state := NewState(StaticInfo{NodeName: "race-node", FlowMapCapacity: 512})
	srv, err := ListenAndServe(sock, state, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client := NewClient(sock)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := range 50 {
			state.Update(WindowUpdate{
				HarvestTime:     time.Now().UTC(),
				WindowStartMono: uint64(i * 100),
				WindowEndMono:   uint64((i + 1) * 100),
				Health: &autonomav1.ReceptorSelfHealth{
					ActiveFlowEntries: uint32(i),
					FlowMapCapacity:   512,
				},
			})
		}
	}()

	go func() {
		defer wg.Done()
		ctx := context.Background()
		for range 30 {
			if _, err := client.Health(ctx); err != nil {
				t.Errorf("Health: %v", err)
				return
			}
			if _, err := client.Features(ctx); err != nil {
				t.Errorf("Features: %v", err)
				return
			}
			if _, err := client.Flows(ctx); err != nil {
				t.Errorf("Flows: %v", err)
				return
			}
		}
	}()

	wg.Wait()
}
