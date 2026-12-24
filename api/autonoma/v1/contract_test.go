package autonomav1_test

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
)

func TestNucleusDirectiveReservedRange(t *testing.T) {
	ranges := (&autonomav1.NucleusDirective{}).ProtoReflect().Descriptor().ReservedRanges()
	if got := ranges.Len(); got != 1 {
		t.Fatalf("reserved ranges: got %d, want 1", got)
	}
	// ReservedRanges are half-open: [Start, End).
	r := ranges.Get(0)
	if r[0] != 10 || r[1] != 30 {
		t.Fatalf("reserved range: got [%d, %d), want [10, 30)", r[0], r[1])
	}
}

func TestFieldNumbers(t *testing.T) {
	tests := []struct {
		msg   proto.Message
		field protoreflect.Name
		num   protoreflect.FieldNumber
	}{
		{&autonomav1.ReceptorTelemetryBatch{}, "window_part", 10},
		{&autonomav1.ReceptorTelemetryBatch{}, "window_part_count", 11},
		{&autonomav1.WorkloadSnapshot{}, "container_id", 11},
		{&autonomav1.FlowWindowRecord{}, "connect_attempts", 18},
		{&autonomav1.FlowWindowRecord{}, "active_closes", 19},
		{&autonomav1.FlowWindowRecord{}, "connect_successes", 11},
		{&autonomav1.FlowWindowRecord{}, "connect_failures", 12},
		{&autonomav1.CgroupResourceDelta{}, "memory_max_events_delta", 13},
		{&autonomav1.CgroupResourceDelta{}, "memory_oom_kill_events_delta", 14},
		{&autonomav1.CgroupResourceDelta{}, "psi_cpu_full_delta_usec", 15},
		{&autonomav1.CgroupResourceDelta{}, "psi_io_full_delta_usec", 16},
		{&autonomav1.NucleusDirective{}, "include_namespaces", 4},
		{&autonomav1.NucleusDirective{}, "include_cgroup_prefixes", 5},
		{&autonomav1.NucleusDirective{}, "exclude_cgroup_prefixes", 6},
		{&autonomav1.ReceptorSelfHealth{}, "active_features", 9},
	}
	for _, tt := range tests {
		md := tt.msg.ProtoReflect().Descriptor()
		t.Run(string(md.Name())+"."+string(tt.field), func(t *testing.T) {
			fd := md.Fields().ByName(tt.field)
			if fd == nil {
				t.Fatalf("field %q not found", tt.field)
			}
			if fd.Number() != tt.num {
				t.Fatalf("field number: got %d, want %d", fd.Number(), tt.num)
			}
		})
	}
}

func TestEnumValues(t *testing.T) {
	tests := []struct {
		name string
		got  int32
		want int32
	}{
		{"SIGNAL_CONNECT_FAILURE", int32(autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE), 5},
		{"FEATURE_PSI_CPU_FULL", int32(autonomav1.Feature_FEATURE_PSI_CPU_FULL), 4},
		{"PROTOCOL_UDP", int32(autonomav1.Protocol_PROTOCOL_UDP), 17},
		{"FAMILY_IPV6", int32(autonomav1.Family_FAMILY_IPV6), 10},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s: got %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}

func TestBatchRoundTrip(t *testing.T) {
	in := &autonomav1.ReceptorTelemetryBatch{
		ReceptordVersion:  "0.0.0-test",
		NodeName:          "node-a",
		KernelRelease:     "6.8.0",
		SequenceNo:        42,
		BootTimeUnixNs:    1_700_000_000_000_000_000,
		WindowStartMonoNs: 1_000,
		WindowEndMonoNs:   2_000,
		WindowPart:        1,
		WindowPartCount:   3,
		SelfHealth: &autonomav1.ReceptorSelfHealth{
			ActiveFlowEntries: 7,
			ActiveFeatures:    []autonomav1.Feature{autonomav1.Feature_FEATURE_PSI, autonomav1.Feature_FEATURE_PSI_CPU_FULL},
		},
		Workloads: []*autonomav1.WorkloadSnapshot{{
			CgroupId:      1234,
			CgroupPath:    "/kubepods/pod/abc",
			Namespace:     "default",
			PodUid:        "uid-1",
			PodName:       "web-0",
			ContainerName: "app",
			ContainerId:   "containerd://deadbeef",
			Resources: &autonomav1.CgroupResourceDelta{
				SampleMonoNs:             1_500,
				MemoryMaxEventsDelta:     2,
				MemoryOomKillEventsDelta: 1,
				PsiCpuFullDeltaUsec:      300,
				PsiIoFullDeltaUsec:       400,
			},
			Flows: []*autonomav1.FlowWindowRecord{{
				Direction:        autonomav1.Direction_DIRECTION_EGRESS,
				Protocol:         autonomav1.Protocol_PROTOCOL_TCP,
				Family:           autonomav1.Family_FAMILY_IPV4,
				RemoteIp:         []byte{10, 0, 0, 1},
				RemotePort:       5432,
				TxBytes:          100,
				RxBytes:          200,
				ConnectSuccesses: 3,
				ConnectFailures:  1,
				ConnectAttempts:  4,
				ActiveCloses:     2,
			}},
			Signals: []*autonomav1.PrecursorRecord{{
				MonoNs:     1_800,
				Kind:       autonomav1.SignalKind_SIGNAL_CONNECT_FAILURE,
				Direction:  autonomav1.Direction_DIRECTION_EGRESS,
				Protocol:   autonomav1.Protocol_PROTOCOL_TCP,
				Family:     autonomav1.Family_FAMILY_IPV4,
				RemoteIp:   []byte{10, 0, 0, 1},
				RemotePort: 5432,
				ReasonCode: 111,
			}},
		}},
	}

	raw, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out := &autonomav1.ReceptorTelemetryBatch{}
	if err := proto.Unmarshal(raw, out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !proto.Equal(in, out) {
		t.Fatalf("round trip mismatch:\n in: %v\nout: %v", in, out)
	}
}
