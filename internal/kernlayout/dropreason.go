package kernlayout

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf/btf"
)

// DefaultDropReasonDenylist lists the benign skb_drop_reason enumerators
// excluded from DROP_REASON_FILTER by default (docs/SRS.md FR-2.3).
// Enumerators not present on the running kernel are ignored.
var DefaultDropReasonDenylist = []string{
	"SKB_NOT_DROPPED_YET",
	"SKB_CONSUMED",
	"SKB_DROP_REASON_NOT_SPECIFIED",
	"SKB_DROP_REASON_SOCKET_CLOSE",
}

// dropReasonSentinels are enum skb_drop_reason entries that are bounds or
// bitmasks rather than actual drop reasons.
var dropReasonSentinels = []string{
	"SKB_DROP_REASON_MAX",
	"SKB_DROP_REASON_SUBSYS_MASK",
}

// ProbeKfreeSkbReason reports whether the kernel's tp_btf/kfree_skb
// tracepoint carries a reason argument (Linux >= 5.17, docs/SRS.md FR-2.3).
//
// In kernel BTF, `btf_trace_kfree_skb` is a typedef to a function pointer:
//   - Linux < 5.17:  (void *__data, struct sk_buff *skb, void *location)              [3 params]
//   - Linux >= 5.17: (void *__data, struct sk_buff *skb, void *location, enum reason) [4 params]
func ProbeKfreeSkbReason(spec *btf.Spec) bool {
	var td *btf.Typedef
	if err := spec.TypeByName("btf_trace_kfree_skb", &td); err != nil {
		return false
	}
	ptr, ok := btf.UnderlyingType(td.Type).(*btf.Pointer)
	if !ok {
		return false
	}
	fp, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok {
		return false
	}
	return len(fp.Params) >= 4
}

// ResolveDropReasons probes whether kfree_skb carries a reason argument and,
// if so, resolves enum skb_drop_reason from spec. It returns the actionable
// reason codes mapped to their enumerator names, excluding denylist entries
// and non-reason sentinels (SKB_DROP_REASON_MAX, SKB_DROP_REASON_SUBSYS_MASK).
//
// When denylist is nil, DefaultDropReasonDenylist is used. On kernels without
// a kfree_skb reason argument (< 5.17), it returns (nil, false, nil).
func ResolveDropReasons(spec *btf.Spec, denylist []string) (map[uint32]string, bool, error) {
	if !ProbeKfreeSkbReason(spec) {
		return nil, false, nil
	}
	var enum *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &enum); err != nil {
		return nil, false, fmt.Errorf("btf_trace_kfree_skb has reason parameter but enum skb_drop_reason is missing: %w", err)
	}
	if denylist == nil {
		denylist = DefaultDropReasonDenylist
	}
	denied := make(map[string]struct{}, len(denylist)+len(dropReasonSentinels))
	for _, name := range denylist {
		denied[name] = struct{}{}
	}
	for _, name := range dropReasonSentinels {
		denied[name] = struct{}{}
	}

	out := make(map[uint32]string, len(enum.Values))
	for _, v := range enum.Values {
		if _, skip := denied[v.Name]; skip {
			continue
		}
		out[uint32(v.Value)] = v.Name
	}
	return out, true, nil
}

// DropReasonCodes returns the sorted numeric codes of a ResolveDropReasons map,
// suitable for passing to bpfload.Options.DropReasons.
func DropReasonCodes(reasons map[uint32]string) []uint32 {
	if len(reasons) == 0 {
		return nil
	}
	codes := make([]uint32, 0, len(reasons))
	for code := range reasons {
		codes = append(codes, code)
	}
	slices.Sort(codes)
	return codes
}
