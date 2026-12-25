package nucleus

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

func get(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// fixture ingests one workload that has every part of the API shape: a
// resource delta, two endpoints and a signal.
func fixture(t *testing.T) (*Store, http.Handler) {
	t.Helper()
	s := NewStore(newClock().now)

	conn := egressTCP(cloudflare, 443)
	conn.TxBytes, conn.ConnectAttempts, conn.ConnectSuccesses = 10, 1, 1
	refused := egressTCP(net.ParseIP("10.43.0.10").To4(), 5432)
	refused.ConnectAttempts, refused.ConnectFailures = 1, 1

	ws := snapshot(123, "e2e", "e2e-client", "client", conn, refused)
	ws.Resources = &autonomav1.CgroupResourceDelta{CpuUsageDeltaUsec: 11, CpuThrottledDeltaUsec: 2, MemoryCurrentBytes: 4096, PsiCpuSomeDeltaUsec: 3}
	ws.Signals = []*autonomav1.PrecursorRecord{{
		MonoNs: 1_000, Kind: autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE,
		Direction: autonomav1.Direction_DIRECTION_EGRESS, Protocol: autonomav1.Protocol_PROTOCOL_TCP,
		RemoteIp: net.ParseIP("10.43.0.10").To4(), RemotePort: 5432, ReasonCode: 111,
	}}
	b := batch("k3d-autonoma-e2e-server-0", 1, ws, snapshot(0, "", "", ""))
	b.BootTimeUnixNs = 1_800_000_000_000_000_000
	b.ReceptordVersion, b.KernelRelease = "dev", "6.8.0-39-generic"
	b.SelfHealth = &autonomav1.ReceptorSelfHealth{RingbufEventsDropped: 4, GrpcBatchesDropped: 2, ActiveFlowEntries: 9}
	s.Ingest(b)
	return s, NewHTTPHandler(s, prometheus.NewRegistry())
}

// hasKeys fails the test unless m has every key.
func hasKeys(t *testing.T, what string, m map[string]any, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			t.Errorf("%s has no %q: %v", what, k, m)
		}
	}
}

func TestHTTPWorkloadsJSON(t *testing.T) {
	_, h := fixture(t)
	rec := get(t, h, "/v1/workloads?namespace=e2e&pod=e2e-client")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}

	var got []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("body is not a JSON array of objects: %v\n%s", err, rec.Body)
	}
	if len(got) != 1 {
		t.Fatalf("got %d workloads, want 1: %s", len(got), rec.Body)
	}
	w := got[0]
	hasKeys(t, "workload", w, "node", "cgroup_id", "namespace", "pod", "container", "systemd_unit", "last_seen", "resources", "endpoints", "signals")
	if w["node"] != "k3d-autonoma-e2e-server-0" || w["cgroup_id"] != float64(123) || w["namespace"] != "e2e" ||
		w["pod"] != "e2e-client" || w["container"] != "client" || w["systemd_unit"] != "" {
		t.Errorf("workload = %v", w)
	}

	res := w["resources"].(map[string]any)
	hasKeys(t, "resources", res, "cpu_usage_delta_usec", "cpu_throttled_delta_usec", "memory_current_bytes", "psi_cpu_some_delta_usec")
	if res["cpu_usage_delta_usec"] != float64(11) || res["memory_current_bytes"] != float64(4096) {
		t.Errorf("resources = %v", res)
	}

	eps := w["endpoints"].([]any)
	if len(eps) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(eps))
	}
	ep := eps[0].(map[string]any)
	hasKeys(t, "endpoint", ep, "direction", "protocol", "remote_ip", "remote_port", "local_port",
		"tx_bytes", "rx_bytes", "connect_attempts", "connect_successes", "connect_failures",
		"srtt_avg_us", "first_seen", "last_seen", "tx_packets", "rx_packets", "active_closes")
	// Sorted by IP: 1.1.1.1 before 10.43.0.10 (as text).
	if ep["direction"] != "EGRESS" || ep["protocol"] != "TCP" || ep["remote_ip"] != "1.1.1.1" ||
		ep["remote_port"] != float64(443) || ep["local_port"] != float64(0) || ep["tx_bytes"] != float64(10) {
		t.Errorf("endpoint = %v", ep)
	}
	if refused := eps[1].(map[string]any); refused["connect_failures"] != float64(1) || refused["remote_ip"] != "10.43.0.10" {
		t.Errorf("refused endpoint = %v", refused)
	}

	sigs := w["signals"].([]any)
	if len(sigs) != 1 {
		t.Fatalf("got %d signals, want 1", len(sigs))
	}
	sig := sigs[0].(map[string]any)
	hasKeys(t, "signal", sig, "kind", "remote_ip", "remote_port", "reason_code", "time")
	if sig["kind"] != "CONNECT_FAILURE" || sig["remote_ip"] != "10.43.0.10" || sig["remote_port"] != float64(5432) || sig["reason_code"] != float64(111) {
		t.Errorf("signal = %v", sig)
	}
}

func TestHTTPWorkloadsEmptyShapes(t *testing.T) {
	_, h := fixture(t)

	// No match: an empty array, not null.
	if body := strings.TrimSpace(get(t, h, "/v1/workloads?namespace=nope").Body.String()); body != "[]" {
		t.Errorf("no match = %q, want []", body)
	}

	// The node-scope workload (cgroup 0) has no resources, endpoints or
	// signals: null, [] and [].
	var got []map[string]any
	if err := json.Unmarshal(get(t, h, "/v1/workloads").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0]["cgroup_id"] != float64(0) {
		t.Fatalf("workloads = %v, want the node scope first", got)
	}
	node := got[0]
	if node["resources"] != nil {
		t.Errorf("resources = %v, want null", node["resources"])
	}
	if eps, ok := node["endpoints"].([]any); !ok || len(eps) != 0 {
		t.Errorf("endpoints = %#v, want []", node["endpoints"])
	}
	if sigs, ok := node["signals"].([]any); !ok || len(sigs) != 0 {
		t.Errorf("signals = %#v, want []", node["signals"])
	}
}

func TestHTTPNodesJSON(t *testing.T) {
	_, h := fixture(t)
	rec := get(t, h, "/v1/nodes")
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	var got []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%v\n%s", err, rec.Body)
	}
	if len(got) != 1 {
		t.Fatalf("got %d nodes: %s", len(got), rec.Body)
	}
	n := got[0]
	hasKeys(t, "node", n, "node", "receptord_version", "kernel_release", "last_seen", "batches", "self_health")
	if n["node"] != "k3d-autonoma-e2e-server-0" || n["receptord_version"] != "dev" || n["kernel_release"] != "6.8.0-39-generic" || n["batches"] != float64(1) {
		t.Errorf("node = %v", n)
	}
	sh := n["self_health"].(map[string]any)
	hasKeys(t, "self_health", sh, "ringbuf_events_dropped", "grpc_batches_dropped", "active_flow_entries", "tracked_cgroups",
		"skb_events_filtered", "sock_ctx_misses", "precursor_events_ratelimited", "flow_map_capacity", "active_features")
	if sh["ringbuf_events_dropped"] != float64(4) || sh["grpc_batches_dropped"] != float64(2) {
		t.Errorf("self_health = %v", sh)
	}
}

func TestHTTPHealthzAndMethods(t *testing.T) {
	_, h := fixture(t)
	if rec := get(t, h, "/healthz"); rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Errorf("/healthz = %d %q", rec.Code, rec.Body)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/workloads", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /v1/workloads = %d, want 405", rec.Code)
	}
	if rec := get(t, h, "/v1/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("GET /v1/nope = %d, want 404", rec.Code)
	}
}

func TestMetricsExposed(t *testing.T) {
	s, h := fixture(t)
	b := batch("k3d-autonoma-e2e-server-0", 2)
	b.SelfHealth = &autonomav1.ReceptorSelfHealth{RingbufEventsDropped: 7, GrpcBatchesDropped: 3, ActiveFlowEntries: 12}
	s.Ingest(b)
	s.Ingest(batch("silent-node", 1)) // never reported self-health

	// Over a real server, so the exposition format is what a scraper gets.
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}

	lines := map[string]bool{}
	for _, l := range strings.Split(body, "\n") {
		lines[l] = true
	}
	for _, want := range []string{
		`nucleusd_batches_total{node="k3d-autonoma-e2e-server-0"} 2`,
		`nucleusd_batches_total{node="silent-node"} 1`,
		`nucleusd_receptor_ringbuf_dropped{node="k3d-autonoma-e2e-server-0"} 7`,
		`nucleusd_receptor_grpc_batches_dropped{node="k3d-autonoma-e2e-server-0"} 3`,
		`nucleusd_receptor_active_flows{node="k3d-autonoma-e2e-server-0"} 12`,
		`nucleusd_workloads 2`,
		`nucleusd_endpoints_evicted_total 0`,
		`nucleusd_workloads_evicted_total 0`,
	} {
		if !lines[want] {
			t.Errorf("/metrics lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, `nucleusd_receptor_ringbuf_dropped{node="silent-node"}`) {
		t.Error("a node without self-health got receptor metrics")
	}
}

func TestMetricsWorkloadsDropsStale(t *testing.T) {
	clk := newClock()
	s := NewStore(clk.now)
	reg := prometheus.NewRegistry()
	h := NewHTTPHandler(s, reg)
	s.Ingest(batch("n", 1, snapshot(1, "ns", "p", "c")))

	if !strings.Contains(get(t, h, "/metrics").Body.String(), "nucleusd_workloads 1\n") {
		t.Fatal("want nucleusd_workloads 1")
	}
	clk.advance(workloadTTL + 1)
	if !strings.Contains(get(t, h, "/metrics").Body.String(), "nucleusd_workloads 0\n") {
		t.Error("a stale workload is still counted")
	}
}
