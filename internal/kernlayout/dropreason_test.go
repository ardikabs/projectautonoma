package kernlayout

import (
	"slices"
	"testing"

	"github.com/cilium/ebpf/btf"
)

func kfreeSkbSpec(t *testing.T, withReason bool, enumValues []btf.EnumValue) *btf.Spec {
	t.Helper()
	voidPtr := &btf.Pointer{Target: &btf.Void{}}
	skb := &btf.Struct{Name: "sk_buff", Size: 8, Members: []btf.Member{field("head", voidPtr, 0)}}
	params := []btf.FuncParam{
		{Name: "__data", Type: voidPtr},
		{Name: "skb", Type: &btf.Pointer{Target: skb}},
		{Name: "location", Type: voidPtr},
	}
	var types []btf.Type
	if withReason {
		if enumValues != nil {
			enum := &btf.Enum{Name: "skb_drop_reason", Size: 4, Values: enumValues}
			params = append(params, btf.FuncParam{Name: "reason", Type: enum})
			types = append(types, enum)
		} else {
			params = append(params, btf.FuncParam{Name: "reason", Type: u32t})
		}
	}
	td := &btf.Typedef{
		Name: "btf_trace_kfree_skb",
		Type: &btf.Pointer{
			Target: &btf.FuncProto{Return: &btf.Void{}, Params: params},
		},
	}
	types = append(types, skb, td)
	return newSpec(t, types...)
}

func TestProbeKfreeSkbReason(t *testing.T) {
	if ProbeKfreeSkbReason(kfreeSkbSpec(t, false, nil)) {
		t.Error("pre-5.17 3-param kfree_skb reported as having reason")
	}
	if !ProbeKfreeSkbReason(kfreeSkbSpec(t, true, []btf.EnumValue{{Name: "SKB_NOT_DROPPED_YET", Value: 0}})) {
		t.Error("5.17+ 4-param kfree_skb reported as lacking reason")
	}
	if ProbeKfreeSkbReason(newSpec(t, &btf.Struct{Name: "sock", Size: 8})) {
		t.Error("spec without btf_trace_kfree_skb reported as having reason")
	}
}

func TestResolveDropReasons(t *testing.T) {
	vals := []btf.EnumValue{
		{Name: "SKB_NOT_DROPPED_YET", Value: 0},
		{Name: "SKB_CONSUMED", Value: 1},
		{Name: "SKB_DROP_REASON_NOT_SPECIFIED", Value: 2},
		{Name: "SKB_DROP_REASON_NO_SOCKET", Value: 3},
		{Name: "SKB_DROP_REASON_TCP_CSUM", Value: 5},
		{Name: "SKB_DROP_REASON_SOCKET_CLOSE", Value: 37},
		{Name: "SKB_DROP_REASON_MAX", Value: 87},
		{Name: "SKB_DROP_REASON_SUBSYS_MASK", Value: 0xffff0000},
	}

	t.Run("Pre517Unsupported", func(t *testing.T) {
		reasons, ok, err := ResolveDropReasons(kfreeSkbSpec(t, false, nil), nil)
		if err != nil || ok || reasons != nil {
			t.Fatalf("got (%v, %v, %v), want (nil, false, nil)", reasons, ok, err)
		}
	})

	t.Run("DefaultDenylist", func(t *testing.T) {
		reasons, ok, err := ResolveDropReasons(kfreeSkbSpec(t, true, vals), nil)
		if err != nil || !ok {
			t.Fatalf("got (%v, %v, %v), want ok with nil err", reasons, ok, err)
		}
		if got := DropReasonCodes(reasons); !slices.Equal(got, []uint32{3, 5}) {
			t.Errorf("codes = %v, want [3 5]; map=%v", got, reasons)
		}
		if reasons[3] != "SKB_DROP_REASON_NO_SOCKET" || reasons[5] != "SKB_DROP_REASON_TCP_CSUM" {
			t.Errorf("unexpected names: %v", reasons)
		}
	})

	t.Run("CustomDenylist", func(t *testing.T) {
		reasons, ok, err := ResolveDropReasons(kfreeSkbSpec(t, true, vals), []string{"SKB_NOT_DROPPED_YET", "SKB_CONSUMED", "SKB_DROP_REASON_NO_SOCKET"})
		if err != nil || !ok {
			t.Fatalf("got (%v, %v, %v), want ok with nil err", reasons, ok, err)
		}
		if got := DropReasonCodes(reasons); !slices.Equal(got, []uint32{2, 5, 37}) {
			t.Errorf("codes = %v, want [2 5 37]; map=%v", got, reasons)
		}
	})

	t.Run("MissingEnumErrors", func(t *testing.T) {
		_, ok, err := ResolveDropReasons(kfreeSkbSpec(t, true, nil), nil)
		if err == nil || ok {
			t.Fatalf("expected error when enum skb_drop_reason is missing, got ok=%v err=%v", ok, err)
		}
	})
}
