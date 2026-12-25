package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/diag"
)

func startTestServer(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "receptord.sock")
	state := diag.NewState(diag.StaticInfo{
		Version:         "v0.1.0-test",
		NodeName:        "node-a",
		KernelRelease:   "6.8.0",
		FlowMapCapacity: 1024,
		LoadedPrograms:  []string{"inet_sock_set_state", "tcp_probe"},
		SkippedPrograms: []string{"udp_recv"},
	})
	state.Update(diag.WindowUpdate{
		HarvestTime:     time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
		FlushInterval:   500 * time.Millisecond,
		DrainPath:       "batch",
		WindowStartMono: 100,
		WindowEndMono:   200,
		Health: &autonomav1.ReceptorSelfHealth{
			ActiveFlowEntries:          128,
			FlowMapCapacity:            1024,
			TrackedCgroups:             1,
			RingbufEventsDropped:       5,
			GrpcBatchesDropped:         1,
			PrecursorEventsRatelimited: 2,
			ActiveFeatures: []autonomav1.Feature{
				autonomav1.Feature_FEATURE_SKB_DROP_REASON,
				autonomav1.Feature_FEATURE_PSI,
			},
		},
		Workloads: []*autonomav1.WorkloadSnapshot{
			{
				CgroupId:      42,
				CgroupPath:    "/kubepods/burstable/pod1/c1",
				Namespace:     "shop",
				PodName:       "cart-0",
				ContainerName: "app",
				Resources: &autonomav1.CgroupResourceDelta{
					CpuUsageDeltaUsec:     4500,
					CpuThrottledDeltaUsec: 120,
					MemoryCurrentBytes:    8192,
					MemoryPeakBytes:       16384,
					PsiCpuSomeDeltaUsec:   10,
					PsiMemSomeDeltaUsec:   20,
					PsiIoSomeDeltaUsec:    30,
				},
				Flows: []*autonomav1.FlowWindowRecord{
					{
						Direction:        autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:         autonomav1.Protocol_PROTOCOL_TCP,
						Family:           autonomav1.Family_FAMILY_IPV4,
						RemoteIp:         []byte{10, 1, 2, 3},
						RemotePort:       5432,
						TxBytes:          512,
						RxBytes:          1024,
						ConnectAttempts:  1,
						ConnectSuccesses: 1,
						SrttSumUs:        400,
						SrttSamples:      2,
					},
				},
				Signals: []*autonomav1.PrecursorRecord{
					{
						MonoNs:     150,
						Kind:       autonomav1.SignalKind_SIGNAL_ZERO_WINDOW_REMOTE,
						Direction:  autonomav1.Direction_DIRECTION_EGRESS,
						Protocol:   autonomav1.Protocol_PROTOCOL_TCP,
						Family:     autonomav1.Family_FAMILY_IPV4,
						RemoteIp:   []byte{10, 1, 2, 3},
						RemotePort: 5432,
						LocalPort:  41000,
					},
				},
			},
		},
	})
	srv, err := diag.ListenAndServe(sock, state, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestReceptorctlCommandsTextAndJSON(t *testing.T) {
	sock := startTestServer(t)

	for _, cmd := range []string{"health", "features", "flows"} {
		t.Run("text/"+cmd, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{"--socket", sock, cmd}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exit %d, stderr=%q", code, stderr.String())
			}
			out := stdout.String()
			switch cmd {
			case "health":
				if !strings.Contains(out, "node-a") || !strings.Contains(out, "128 / 1024") {
					t.Errorf("health output missing expected fields:\n%s", out)
				}
			case "features":
				if !strings.Contains(out, "FEATURE_PSI") || !strings.Contains(out, "tcp_probe") || !strings.Contains(out, "udp_recv") {
					t.Errorf("features output missing expected fields:\n%s", out)
				}
			case "flows":
				if !strings.Contains(out, "shop/cart-0") ||
					!strings.Contains(out, "Resources: cpu_delta=4500us throttled=120us mem=8192B peak=16384B psi_some(cpu/mem/io)=10/20/30us") ||
					!strings.Contains(out, "10.1.2.3:5432") ||
					!strings.Contains(out, "ZERO_WINDOW_REMOTE") {
					t.Errorf("flows output missing expected fields:\n%s", out)
				}
			}
		})

		t.Run("json/"+cmd, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{"--socket", sock, "--output", "json", cmd}, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exit %d, stderr=%q", code, stderr.String())
			}
			var decoded map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
				t.Fatalf("invalid JSON output: %v\n%s", err, stdout.String())
			}
		})
	}
}

func TestReceptorctlArgErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"unknown"},
		{"--socket", "", "health"},
		{"--socket=", "health"},
		{"--output", "yaml", "health"},
		{"--timeout", "0s", "health"},
		{"health", "extra"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Errorf("args %v: exit = %d, want 2 (stderr=%q)", args, code, stderr.String())
		}
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Errorf("--help exit = %d, want 0", code)
	}
}
