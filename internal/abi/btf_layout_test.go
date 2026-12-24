package abi

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// abi_test.go and CheckMapSizes compare sizes and hand-written offsets, which
// cannot see a swap of two same-size fields (SkErr and SkAckBacklog in
// KernelLayout, SrttMinUs and SrttMaxUs in FlowMetrics, ...). The committed
// objects carry the Rust layouts in BTF, so these tests walk those structs and
// compare, member by member and in order, the name and byte offset against
// the Go type.

// goFieldName maps a Rust field name (snake_case, as in BTF) to the name of
// the Go field that mirrors it: each underscore-separated word is capitalised,
// except the initialisms Go spells in capitals ("id" -> "ID", "ip" -> "IP"),
// so cgroup_id is CgroupID, remote_ip is RemoteIP and kn_id is KnID. A leading
// underscore is dropped, so the padding field _pad is Pad.
func goFieldName(rust string) string {
	initialisms := map[string]string{"id": "ID", "ip": "IP"}
	var b strings.Builder
	for _, word := range strings.Split(rust, "_") {
		if word == "" {
			continue
		}
		if up, ok := initialisms[word]; ok {
			b.WriteString(up)
			continue
		}
		b.WriteString(strings.ToUpper(word[:1]) + word[1:])
	}
	return b.String()
}

func TestGoFieldName(t *testing.T) {
	for rust, want := range map[string]string{
		"cgroup_id":      "CgroupID",
		"remote_ip":      "RemoteIP",
		"kn_id":          "KnID",
		"_pad":           "Pad",
		"sk_v6_daddr":    "SkV6Daddr",
		"daddr6":         "Daddr6",
		"srtt_sum_us":    "SrttSumUs",
		"bit_shift":      "BitShift",
		"key":            "Key",
		"tp_bytes_acked": "TpBytesAcked",
	} {
		if got := goFieldName(rust); got != want {
			t.Errorf("goFieldName(%q) = %q, want %q", rust, got, want)
		}
	}
}

// structOf unwraps typedefs and qualifiers around t and returns the struct.
func structOf(t btf.Type) (*btf.Struct, error) {
	s, ok := btf.UnderlyingType(t).(*btf.Struct)
	if !ok {
		return nil, fmt.Errorf("BTF type %v is %T, want a struct", t, btf.UnderlyingType(t))
	}
	return s, nil
}

// findStruct returns the struct named name inside t, looking through the
// wrapper types around a Rust static: RECEPTOR_CONFIG is a
// Global<MaybeUninit<ReceptorConfig>>, i.e. struct -> union -> ManuallyDrop
// struct -> ReceptorConfig.
func findStruct(t btf.Type, name string) *btf.Struct {
	var members []btf.Member
	switch u := btf.UnderlyingType(t).(type) {
	case *btf.Struct:
		if u.Name == name {
			return u
		}
		members = u.Members
	case *btf.Union:
		members = u.Members
	default:
		return nil
	}
	for _, m := range members {
		if found := findStruct(m.Type, name); found != nil {
			return found
		}
	}
	return nil
}

// compareStruct reports every difference between the BTF struct bs (the Rust
// layout) and the Go struct type gt: size, member count, and for each member
// in order its name, byte offset and size. Nested structs are compared
// recursively. path names the struct in messages.
func compareStruct(path string, bs *btf.Struct, gt reflect.Type) []error {
	var errs []error
	if gt.Kind() != reflect.Struct {
		return []error{fmt.Errorf("%s: Go type %s is %s, want a struct", path, gt, gt.Kind())}
	}
	if uintptr(bs.Size) != gt.Size() {
		errs = append(errs, fmt.Errorf("%s: Rust size %d, Go size %d", path, bs.Size, gt.Size()))
	}
	if len(bs.Members) != gt.NumField() {
		errs = append(errs, fmt.Errorf("%s: Rust has %d fields, Go has %d", path, len(bs.Members), gt.NumField()))
	}
	for i := 0; i < min(len(bs.Members), gt.NumField()); i++ {
		m, f := bs.Members[i], gt.Field(i)
		where := fmt.Sprintf("%s field %d", path, i)
		if m.BitfieldSize != 0 {
			errs = append(errs, fmt.Errorf("%s: Rust member %s is a bitfield; the ABI has none", where, m.Name))
			continue
		}
		rustOff := uintptr(m.Offset.Bytes())
		if want := goFieldName(m.Name); f.Name != want || f.Offset != rustOff {
			errs = append(errs, fmt.Errorf("%s: Go %s at offset %d, Rust %s at offset %d (Go name %s)",
				where, f.Name, f.Offset, m.Name, rustOff, want))
			continue
		}
		size, err := btf.Sizeof(m.Type)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: Rust member %s: %w", where, m.Name, err))
			continue
		}
		if uintptr(size) != f.Type.Size() {
			errs = append(errs, fmt.Errorf("%s: Go %s size %d, Rust %s size %d", where, f.Name, f.Type.Size(), m.Name, size))
			continue
		}
		if nested, ok := btf.UnderlyingType(m.Type).(*btf.Struct); ok {
			errs = append(errs, compareStruct(path+"."+f.Name, nested, f.Type)...)
		}
	}
	return errs
}

// btfRoot says where an ABI struct lives in an object's BTF.
type btfRoot struct {
	goType reflect.Type
	// mapName and key select a map's key or value type; variable selects the
	// type of a global variable instead.
	mapName  string
	key      bool
	variable string
	// inGateOnly marks types only the object built with the gate feature has.
	inGateOnly bool
}

// btfRoots lists every ABI struct that crosses the kernel/userspace boundary
// and where the ELF carries its Rust layout.
var btfRoots = []btfRoot{
	{goType: reflect.TypeFor[FlowKey](), mapName: "FLOW_STATS_0", key: true},
	{goType: reflect.TypeFor[FlowMetrics](), mapName: "FLOW_STATS_0"},
	{goType: reflect.TypeFor[FlowKey](), mapName: "FLOW_STATS_1", key: true},
	{goType: reflect.TypeFor[FlowMetrics](), mapName: "FLOW_STATS_1"},
	{goType: reflect.TypeFor[SockCtx](), mapName: "SOCK_CTX"}, // nests FlowKey as .Key
	{goType: reflect.TypeFor[PrecursorEvent](), mapName: "PRECURSOR_EVENTS"},
	{goType: reflect.TypeFor[RateLimitState](), mapName: "PRECURSOR_RATELIMIT"},
	{goType: reflect.TypeFor[ReceptorCounters](), mapName: "RECEPTOR_TELEMETRY"},
	{goType: reflect.TypeFor[ReceptorConfig](), variable: "RECEPTOR_CONFIG"}, // nests KernelLayout, FieldLoc
	{goType: reflect.TypeFor[GateObservation](), mapName: "GATE_OBS", inGateOnly: true},
}

// resolve returns the Rust struct for r in spec.
func (r btfRoot) resolve(spec *ebpf.CollectionSpec) (*btf.Struct, error) {
	if r.variable != "" {
		v, ok := spec.Variables[r.variable]
		if !ok || v.Type == nil {
			return nil, fmt.Errorf("variable %s: missing, or without BTF", r.variable)
		}
		s := findStruct(v.Type.Type, r.goType.Name())
		if s == nil {
			return nil, fmt.Errorf("variable %s: no struct %s in its BTF type", r.variable, r.goType.Name())
		}
		return s, nil
	}
	m, ok := spec.Maps[r.mapName]
	if !ok {
		return nil, fmt.Errorf("map %s: missing", r.mapName)
	}
	typ, side := m.Value, "value"
	if r.key {
		typ, side = m.Key, "key"
	}
	s, err := structOf(typ)
	if err != nil {
		return nil, fmt.Errorf("map %s %s: %w", r.mapName, side, err)
	}
	if s.Name != r.goType.Name() {
		return nil, fmt.Errorf("map %s %s: Rust struct %s, want %s", r.mapName, side, s.Name, r.goType.Name())
	}
	return s, nil
}

func (r btfRoot) String() string {
	if r.variable != "" {
		return r.variable
	}
	if r.key {
		return r.mapName + " key"
	}
	return r.mapName + " value"
}

// TestGoFieldsMatchBTF checks the Go ABI types against the Rust layouts in
// both committed objects, so a same-size field swap on either side fails here.
func TestGoFieldsMatchBTF(t *testing.T) {
	for objName, spec := range embeddedSpecs(t) {
		for _, root := range btfRoots {
			if root.inGateOnly && objName != "gate" {
				continue
			}
			t.Run(objName+"/"+root.String(), func(t *testing.T) {
				bs, err := root.resolve(spec)
				if err != nil {
					t.Fatal(err)
				}
				for _, err := range compareStruct(root.goType.Name(), bs, root.goType) {
					t.Error(err)
				}
			})
		}
	}
}

// TestCompareStructReportsSwappedFields shows compareStruct bites: two Go
// fields of the same type in the wrong order give the right sizes and
// offsets and still fail, naming both offsets.
func TestCompareStructReportsSwappedFields(t *testing.T) {
	type swapped struct {
		SrttMaxUs uint32 // Rust: srtt_min_us at 0
		SrttMinUs uint32 // Rust: srtt_max_us at 4
	}
	rust := &btf.Struct{Name: "Pair", Size: 8, Members: []btf.Member{
		{Name: "srtt_min_us", Type: &btf.Int{Name: "u32", Size: 4}, Offset: 0},
		{Name: "srtt_max_us", Type: &btf.Int{Name: "u32", Size: 4}, Offset: 32},
	}}

	errs := compareStruct("Pair", rust, reflect.TypeFor[swapped]())
	if len(errs) != 2 {
		t.Fatalf("compareStruct returned %d errors, want 2: %v", len(errs), errs)
	}
	for _, want := range []string{"Pair field 0", "Go SrttMaxUs at offset 0", "Rust srtt_min_us at offset 0"} {
		if !strings.Contains(errs[0].Error(), want) {
			t.Errorf("error %q does not mention %q", errs[0], want)
		}
	}
}
