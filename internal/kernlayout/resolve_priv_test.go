//go:build privileged

package kernlayout

import (
	"os"
	"reflect"
	"testing"

	"github.com/cilium/ebpf/btf"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

func TestResolveRunningKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("run as root through make test-priv (/sys/kernel/btf/vmlinux itself is mode 0444)")
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatal(err)
	}

	layout, err := Resolve(spec)
	if err != nil {
		t.Fatal(err)
	}

	v := reflect.ValueOf(layout)
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		loc := v.Field(i).Interface().(abi.FieldLoc)
		t.Logf("%-18s offset=%-5d bit_shift=%d bit_size=%d size=%-2d present=%d",
			name, loc.Offset, loc.BitShift, loc.BitSize, loc.Size, loc.Present)
		if loc.Present != 1 {
			t.Errorf("%s: present = %d, want 1", name, loc.Present)
		}
	}

	// Sizes the probe programs depend on: the kernel types these fields have
	// had since before 5.15.
	for _, c := range []struct {
		name string
		loc  abi.FieldLoc
		size uint8
	}{
		{"tp_srtt_us", layout.TpSrttUs, 4},
		{"kn_id", layout.KnID, 8},
		{"sk_family", layout.SkFamily, 2},
		{"sk_state", layout.SkState, 1},
		{"sk_v6_daddr", layout.SkV6Daddr, 16},
		{"sk_cgroup", layout.SkCgroup, 8},
		{"tp_bytes_acked", layout.TpBytesAcked, 8},
		{"icsk_accept_qlen", layout.IcskAcceptQlen, 4},
		{"msg_name", layout.MsgName, 8},
		{"skb_sk", layout.SkbSk, 8},
		{"skb_protocol", layout.SkbProtocol, 2},
	} {
		if c.loc.Size != c.size {
			t.Errorf("%s: size = %d, want %d", c.name, c.loc.Size, c.size)
		}
	}

	reasons, supported, err := ResolveDropReasons(spec, nil)
	if err != nil {
		t.Fatalf("ResolveDropReasons: %v", err)
	}
	t.Logf("kfree_skb reason supported=%v actionable_reasons=%d", supported, len(reasons))
	if supported {
		if len(reasons) == 0 {
			t.Error("kfree_skb reason is supported but ResolveDropReasons returned 0 actionable reasons")
		}
		for _, denied := range DefaultDropReasonDenylist {
			for code, name := range reasons {
				if name == denied {
					t.Errorf("benign reason %s (%d) present in actionable set", name, code)
				}
			}
		}
	}
}
