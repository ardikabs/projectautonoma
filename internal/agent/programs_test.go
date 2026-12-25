package agent

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/ardikabs/projectautonoma/internal/bpfload"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
)

// The production object carries exactly the plan's programs, each name fits
// the kernel's 15-character program name (BPF_OBJ_NAME_LEN - 1, so the name
// bpftool and the kernel show is the one the loader matches), and every
// program that is not tp_btf (so needs fentry, which arm64 below 6.4 cannot
// attach) is in the optional group the agent loads with.
func TestProductionProgramSet(t *testing.T) {
	spec, err := bpfload.ParseSpec(bpfobj.Receptord())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"skb_drop", "tcp_conn_req", "tcp_probe", "tcp_retransmit", "tcp_sendmsg",
		"tcp_set_state", "tcp_v4_conn_in", "tcp_v4_connect", "tcp_v4_syn_recv",
		"tcp_v6_conn_in", "tcp_v6_connect", "tcp_v6_syn_recv", "udp_recv",
		"udp_sendmsg", "udp_v6_sendmsg",
	}
	if got := slices.Sorted(maps.Keys(spec.Programs)); !slices.Equal(got, want) {
		t.Fatalf("programs = %v, want %v", got, want)
	}
	for name, p := range spec.Programs {
		if len(name) > 15 {
			t.Errorf("program %s: name has %d characters, the kernel keeps 15", name, len(name))
		}
		if p.Type == ebpf.Tracing && p.AttachType == ebpf.AttachTraceRawTp {
			continue // tp_btf attaches on every supported kernel
		}
		optional := slices.ContainsFunc(OptionalPrefixes, func(prefix string) bool {
			return strings.HasPrefix(name, prefix)
		})
		if !optional {
			t.Errorf("program %s (%v/%v) is not tp_btf and matches none of OptionalPrefixes %v",
				name, p.Type, p.AttachType, OptionalPrefixes)
		}
	}
}
