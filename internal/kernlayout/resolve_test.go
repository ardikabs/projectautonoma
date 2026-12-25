package kernlayout

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

var (
	u8t  = &btf.Int{Name: "u8", Size: 1, Encoding: btf.Unsigned}
	u16t = &btf.Int{Name: "u16", Size: 2, Encoding: btf.Unsigned}
	u32t = &btf.Int{Name: "u32", Size: 4, Encoding: btf.Unsigned}
	u64t = &btf.Int{Name: "u64", Size: 8, Encoding: btf.Unsigned}
	i32t = &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
)

// field is a plain member at a byte offset.
func field(name string, typ btf.Type, byteOff uint32) btf.Member {
	return btf.Member{Name: name, Type: typ, Offset: btf.Bits(byteOff * 8)}
}

// bitfield is a bitfield member at a bit offset from the start of its struct.
func bitfield(name string, typ btf.Type, bitOff, bits uint32) btf.Member {
	return btf.Member{Name: name, Type: typ, Offset: btf.Bits(bitOff), BitfieldSize: btf.Bits(bits)}
}

// anon is an unnamed struct or union member.
func anon(typ btf.Type, byteOff uint32) btf.Member {
	return field("", typ, byteOff)
}

func newSpec(t *testing.T, types ...btf.Type) *btf.Spec {
	t.Helper()
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := b.Spec()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func mustResolve(t *testing.T, spec *btf.Spec, root, path string) abi.FieldLoc {
	t.Helper()
	loc, err := ResolveField(spec, root, path)
	if err != nil {
		t.Fatalf("ResolveField(%s, %s): %v", root, path, err)
	}
	return loc
}

func wantLoc(t *testing.T, got, want abi.FieldLoc) {
	t.Helper()
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestResolveNestedThroughAnonymousUnion(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 8, Members: []btf.Member{
		field("__sk_common", &btf.Struct{Name: "sock_common", Size: 8, Members: []btf.Member{
			anon(&btf.Union{Size: 8, Members: []btf.Member{
				anon(&btf.Struct{Size: 8, Members: []btf.Member{
					field("skc_daddr", u32t, 0),
					field("skc_rcv_saddr", u32t, 4),
				}}, 0),
			}}, 0),
		}}, 0),
	}})

	loc := mustResolve(t, spec, "sock", "__sk_common.skc_rcv_saddr")
	wantLoc(t, loc, abi.FieldLoc{Offset: 4, Size: 4, Present: 1})
}

// Member offsets are relative to the immediate container, so every level
// between the root and the field contributes.
func TestResolveAccumulatesOffsets(t *testing.T) {
	inner := &btf.Struct{Name: "inner", Size: 24, Members: []btf.Member{
		field("pad", u64t, 0),
		anon(&btf.Union{Size: 16, Members: []btf.Member{
			field("whole", &btf.Int{Name: "u128", Size: 16}, 0),
			anon(&btf.Struct{Size: 16, Members: []btf.Member{
				field("lo", u64t, 0),
				field("hi", u64t, 8),
			}}, 0),
		}}, 8),
	}}
	spec := newSpec(t, &btf.Struct{Name: "outer", Size: 64, Members: []btf.Member{
		field("pad", u64t, 0),
		field("in", inner, 32),
	}})

	wantLoc(t, mustResolve(t, spec, "outer", "in.hi"), abi.FieldLoc{Offset: 32 + 8 + 8, Size: 8, Present: 1})
}

func TestResolveBitfield(t *testing.T) {
	// The 5.15/6.1 layout of struct sock: one u32 of bitfields at byte 4.
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 16, Members: []btf.Member{
		field("sk_err", i32t, 0),
		bitfield("sk_padding", u32t, 32, 1),
		bitfield("sk_kern_sock", u32t, 33, 1),
		bitfield("sk_no_check_tx", u32t, 34, 1),
		bitfield("sk_no_check_rx", u32t, 35, 1),
		bitfield("sk_userlocks", u32t, 36, 4),
		bitfield("sk_protocol", u32t, 40, 8),
		bitfield("sk_type", u32t, 48, 16),
	}})

	wantLoc(t, mustResolve(t, spec, "sock", "sk_userlocks"),
		abi.FieldLoc{Offset: 4, BitShift: 4, BitSize: 4, Size: 1, Present: 1})
	// A byte-aligned 8-bit bitfield is a whole byte, but still a bitfield.
	wantLoc(t, mustResolve(t, spec, "sock", "sk_protocol"),
		abi.FieldLoc{Offset: 5, BitShift: 0, BitSize: 8, Size: 1, Present: 1})
	wantLoc(t, mustResolve(t, spec, "sock", "sk_kern_sock"),
		abi.FieldLoc{Offset: 4, BitShift: 1, BitSize: 1, Size: 1, Present: 1})
}

func TestResolvePlainU8Userlocks(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 8, Members: []btf.Member{
		field("sk_userlocks", u8t, 5),
	}})

	wantLoc(t, mustResolve(t, spec, "sock", "sk_userlocks"),
		abi.FieldLoc{Offset: 5, BitSize: 0, Size: 1, Present: 1})
}

func TestResolveMissingFieldNamesPath(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 16, Members: []btf.Member{
		field("sk_cgrp_data", &btf.Struct{Name: "sock_cgroup_data", Size: 8, Members: []btf.Member{
			field("classid", u32t, 0),
		}}, 8),
	}})

	_, err := ResolveField(spec, "sock", "sk_cgrp_data.cgroup")
	if err == nil {
		t.Fatal("resolved a field that does not exist")
	}
	if !strings.Contains(err.Error(), "sock.sk_cgrp_data.cgroup") {
		t.Errorf("error %q does not name sock.sk_cgrp_data.cgroup", err)
	}
}

func TestResolveMissingRootNamesPath(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 8, Members: []btf.Member{field("sk_err", i32t, 0)}})

	_, err := ResolveField(spec, "tcp_sock", "srtt_us")
	if err == nil {
		t.Fatal("resolved a field of a root type that does not exist")
	}
	if !strings.Contains(err.Error(), "tcp_sock.srtt_us") {
		t.Errorf("error %q does not name tcp_sock.srtt_us", err)
	}
}

func TestResolveRejectsStraddlingBitfield(t *testing.T) {
	// 4 bits starting at bit 6 span bytes 0 and 1.
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 8, Members: []btf.Member{
		bitfield("sk_userlocks", u32t, 6, 4),
	}})

	_, err := ResolveField(spec, "sock", "sk_userlocks")
	if err == nil {
		t.Fatal("accepted a bitfield that crosses a byte boundary")
	}
	if !strings.Contains(err.Error(), "sock.sk_userlocks") {
		t.Errorf("error %q does not name sock.sk_userlocks", err)
	}
}

func TestResolveRejectsWideBitfield(t *testing.T) {
	// Byte-aligned, but wider than the single byte the kernel side reads.
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 8, Members: []btf.Member{
		bitfield("sk_type", u32t, 16, 16),
	}})

	if _, err := ResolveField(spec, "sock", "sk_type"); err == nil {
		t.Fatal("accepted a 16-bit bitfield")
	}
}

// struct_group(headers, ...) in newer sk_buff duplicates the members inside a
// named struct, next to the unnamed one. Only the unnamed copy is searched.
func TestResolveIgnoresNamedStructGroupDuplicate(t *testing.T) {
	network := func(off uint32) []btf.Member {
		return []btf.Member{field("network_header", u16t, off)}
	}
	spec := newSpec(t, &btf.Struct{Name: "sk_buff", Size: 256, Members: []btf.Member{
		anon(&btf.Union{Size: 64, Members: []btf.Member{
			field("headers", &btf.Struct{Size: 64, Members: network(0x30)}, 0),
			anon(&btf.Struct{Size: 64, Members: network(4)}, 0),
		}}, 0xb0),
	}})

	// The named copy comes first in the union and sits at a different offset.
	wantLoc(t, mustResolve(t, spec, "sk_buff", "network_header"),
		abi.FieldLoc{Offset: 0xb0 + 4, Size: 2, Present: 1})
}

func TestResolveNeverDescendsIntoNamedMembers(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 16, Members: []btf.Member{
		field("named", &btf.Struct{Name: "inner", Size: 8, Members: []btf.Member{
			field("hidden", u32t, 0),
		}}, 0),
	}})

	_, err := ResolveField(spec, "sock", "hidden")
	if err == nil {
		t.Fatal("found a member inside a named struct without naming the struct")
	}
	if !strings.Contains(err.Error(), "sock.hidden") {
		t.Errorf("error %q does not name sock.hidden", err)
	}
}

func TestResolvePrefersNamedMemberOverAnonymous(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 16, Members: []btf.Member{
		anon(&btf.Union{Size: 4, Members: []btf.Member{field("x", u32t, 0)}}, 0),
		field("x", u32t, 8),
	}})

	wantLoc(t, mustResolve(t, spec, "sock", "x"), abi.FieldLoc{Offset: 8, Size: 4, Present: 1})
}

func TestResolveSizesThroughTypedefsAndQualifiers(t *testing.T) {
	atomicT := &btf.Typedef{Name: "atomic_t", Type: &btf.Struct{Size: 4, Members: []btf.Member{
		field("counter", i32t, 0),
	}}}
	in6 := &btf.Struct{Name: "in6_addr", Size: 16, Members: []btf.Member{
		field("u6_addr8", &btf.Array{Index: u32t, Type: u8t, Nelems: 16}, 0),
	}}
	cgroup := &btf.Struct{Name: "cgroup", Size: 8, Members: []btf.Member{field("x", u64t, 0)}}
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 128, Members: []btf.Member{
		field("state", &btf.Volatile{Type: u8t}, 0),
		field("family", &btf.Typedef{Name: "sa_family_t", Type: u16t}, 2),
		field("qlen", &btf.Const{Type: atomicT}, 4),
		field("cgroup", &btf.Pointer{Target: cgroup}, 8),
		field("v6", in6, 16),
		field("bytes", &btf.Typedef{Name: "u64", Type: &btf.Typedef{Name: "__u64", Type: u64t}}, 32),
	}})

	for _, tc := range []struct {
		path string
		want abi.FieldLoc
	}{
		{"state", abi.FieldLoc{Offset: 0, Size: 1, Present: 1}},
		{"family", abi.FieldLoc{Offset: 2, Size: 2, Present: 1}},
		{"qlen", abi.FieldLoc{Offset: 4, Size: 4, Present: 1}},
		{"cgroup", abi.FieldLoc{Offset: 8, Size: 8, Present: 1}},
		{"v6", abi.FieldLoc{Offset: 16, Size: 16, Present: 1}},
		{"bytes", abi.FieldLoc{Offset: 32, Size: 8, Present: 1}},
	} {
		t.Run(tc.path, func(t *testing.T) { wantLoc(t, mustResolve(t, spec, "sock", tc.path), tc.want) })
	}
}

func TestResolveDescendsThroughTypedefAndQualifiedContainers(t *testing.T) {
	inner := &btf.Struct{Name: "inner", Size: 8, Members: []btf.Member{field("v", u32t, 4)}}
	spec := newSpec(t, &btf.Struct{Name: "outer", Size: 32, Members: []btf.Member{
		field("c", &btf.Const{Type: &btf.Typedef{Name: "inner_t", Type: inner}}, 16),
	}})

	wantLoc(t, mustResolve(t, spec, "outer", "c.v"), abi.FieldLoc{Offset: 20, Size: 4, Present: 1})
}

func TestResolveRejectsUnsupportedSize(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 16, Members: []btf.Member{
		field("odd", &btf.Array{Index: u32t, Type: u8t, Nelems: 3}, 0),
		field("big", &btf.Array{Index: u32t, Type: u8t, Nelems: 24}, 4),
	}})

	for _, path := range []string{"odd", "big"} {
		_, err := ResolveField(spec, "sock", path)
		if err == nil {
			t.Errorf("%s: accepted a size the kernel side cannot read", path)
			continue
		}
		if !strings.Contains(err.Error(), "sock."+path) {
			t.Errorf("%s: error %q does not name the path", path, err)
		}
	}
}

func TestResolveRejectsDescendingThroughPointer(t *testing.T) {
	cgroup := &btf.Struct{Name: "cgroup", Size: 8, Members: []btf.Member{field("kn", u64t, 0)}}
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 16, Members: []btf.Member{
		field("cgroup", &btf.Pointer{Target: cgroup}, 0),
	}})

	_, err := ResolveField(spec, "sock", "cgroup.kn")
	if err == nil {
		t.Fatal("followed a pointer; the offset would be meaningless")
	}
	if !strings.Contains(err.Error(), "sock.cgroup.kn") {
		t.Errorf("error %q does not name sock.cgroup.kn", err)
	}
}

func TestResolveRejectsMalformedPath(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "sock", Size: 8, Members: []btf.Member{field("a", u32t, 0)}})

	for _, path := range []string{"", ".", "a.", ".a", "a..b"} {
		if _, err := ResolveField(spec, "sock", path); err == nil {
			t.Errorf("path %q accepted", path)
		}
	}
}

// A synthetic kernel with all 29 members at distinct offsets, nested the way
// the real structs nest them. Pins every field to its destination in
// KernelLayout.
func TestResolveAllFields(t *testing.T) {
	in6 := &btf.Struct{Name: "in6_addr", Size: 16, Members: []btf.Member{
		field("u6_addr8", &btf.Array{Index: u32t, Type: u8t, Nelems: 16}, 0),
	}}
	sockCommon := &btf.Struct{Name: "sock_common", Size: 136, Members: []btf.Member{
		anon(&btf.Union{Size: 8, Members: []btf.Member{
			field("skc_addrpair", u64t, 0),
			anon(&btf.Struct{Size: 8, Members: []btf.Member{
				field("skc_daddr", u32t, 0),
				field("skc_rcv_saddr", u32t, 4),
			}}, 0),
		}}, 0),
		anon(&btf.Union{Size: 4, Members: []btf.Member{
			field("skc_portpair", u32t, 0),
			anon(&btf.Struct{Size: 4, Members: []btf.Member{
				field("skc_dport", u16t, 0),
				field("skc_num", u16t, 2),
			}}, 0),
		}}, 12),
		field("skc_family", u16t, 16),
		field("skc_state", &btf.Volatile{Type: u8t}, 18),
		field("skc_v6_daddr", in6, 56),
	}}
	// The types behind the pointers are the same values as the structs they
	// name, so the spec holds one definition of each.
	kernfsNode := &btf.Struct{Name: "kernfs_node", Size: 136, Members: []btf.Member{
		field("id", u64t, 0x68),
	}}
	cgroup := &btf.Struct{Name: "cgroup", Size: 2240, Members: []btf.Member{
		field("kn", &btf.Pointer{Target: kernfsNode}, 0x120),
	}}
	cgroupData := &btf.Struct{Name: "sock_cgroup_data", Size: 16, Members: []btf.Member{
		field("cgroup", &btf.Pointer{Target: cgroup}, 0),
		field("classid", u32t, 8),
	}}
	sock := &btf.Struct{Name: "sock", Size: 800, Members: []btf.Member{
		field("__sk_common", sockCommon, 0),
		field("sk_err", i32t, 144),
		field("sk_ack_backlog", u32t, 148),
		field("sk_max_ack_backlog", u32t, 152),
		bitfield("sk_userlocks", u32t, 160*8+4, 4),
		bitfield("sk_protocol", u32t, 161*8, 8),
		field("sk_cgrp_data", cgroupData, 168),
	}}
	atomicT := &btf.Typedef{Name: "atomic_t", Type: &btf.Struct{Size: 4, Members: []btf.Member{
		field("counter", i32t, 0),
	}}}
	headers := func(base uint32) []btf.Member {
		return []btf.Member{
			field("protocol", u16t, base),
			field("transport_header", u16t, base+2),
			field("network_header", u16t, base+4),
		}
	}

	spec := newSpec(t,
		sock, cgroup, kernfsNode,
		&btf.Struct{Name: "tcp_sock", Size: 2304, Members: []btf.Member{
			field("segs_in", u32t, 0x640),
			field("segs_out", u32t, 0x644),
			field("srtt_us", u32t, 0x648),
			field("snd_wnd", u32t, 0x64c),
			field("rcv_wnd", u32t, 0x650),
			field("bytes_received", u64t, 0x658),
			field("bytes_acked", u64t, 0x660),
		}},
		&btf.Struct{Name: "inet_connection_sock", Size: 1536, Members: []btf.Member{
			field("icsk_accept_queue", &btf.Struct{Name: "request_sock_queue", Size: 72, Members: []btf.Member{
				field("rskq_lock", u32t, 0),
				field("qlen", atomicT, 0x28),
			}}, 0x2c0),
		}},
		&btf.Struct{Name: "msghdr", Size: 96, Members: []btf.Member{
			field("msg_name", &btf.Pointer{Target: &btf.Void{}}, 0),
			field("msg_namelen", i32t, 8),
		}},
		&btf.Struct{Name: "sk_buff", Size: 232, Members: []btf.Member{
			anon(&btf.Union{Size: 24, Members: []btf.Member{
				anon(&btf.Struct{Size: 24, Members: []btf.Member{
					field("next", u64t, 0),
					field("prev", u64t, 8),
				}}, 0),
			}}, 0),
			anon(&btf.Union{Size: 8, Members: []btf.Member{
				field("sk", &btf.Pointer{Target: sock}, 0),
				field("ip_defrag_offset", i32t, 0),
			}}, 24),
			anon(&btf.Union{Size: 16, Members: []btf.Member{
				anon(&btf.Struct{Size: 16, Members: headers(2)}, 0),
				field("headers", &btf.Struct{Size: 16, Members: headers(0x70)}, 0),
			}}, 0xb0),
			field("head", &btf.Pointer{Target: u8t}, 0xc8),
		}},
	)

	got, err := Resolve(spec)
	if err != nil {
		t.Fatal(err)
	}

	f := func(off uint32, size uint8) abi.FieldLoc { return abi.FieldLoc{Offset: off, Size: size, Present: 1} }
	want := abi.KernelLayout{
		SkFamily:        f(16, 2),
		SkState:         f(18, 1),
		SkNum:           f(12+2, 2),
		SkDport:         f(12, 2),
		SkDaddr:         f(0, 4),
		SkV6Daddr:       f(56, 16),
		SkCgroup:        f(168, 8),
		SkUserlocks:     abi.FieldLoc{Offset: 160, BitShift: 4, BitSize: 4, Size: 1, Present: 1},
		SkErr:           f(144, 4),
		SkAckBacklog:    f(148, 4),
		SkMaxAckBacklog: f(152, 4),
		SkProtocol:      abi.FieldLoc{Offset: 161, BitShift: 0, BitSize: 8, Size: 1, Present: 1},

		CgroupKn: f(0x120, 8),
		KnID:     f(0x68, 8),

		TpSrttUs:        f(0x648, 4),
		TpSndWnd:        f(0x64c, 4),
		TpRcvWnd:        f(0x650, 4),
		TpBytesAcked:    f(0x660, 8),
		TpBytesReceived: f(0x658, 8),
		TpSegsIn:        f(0x640, 4),
		TpSegsOut:       f(0x644, 4),

		IcskAcceptQlen: f(0x2c0+0x28, 4),

		MsgName:    f(0, 8),
		MsgNamelen: f(8, 4),

		SkbHead:            f(0xc8, 8),
		SkbNetworkHeader:   f(0xb2+4, 2),
		SkbTransportHeader: f(0xb2+2, 2),
		SkbSk:              f(24, 8),
		SkbProtocol:        f(0xb2, 2),
	}
	if got != want {
		t.Errorf("layout mismatch\n got  %+v\n want %+v", got, want)
	}
}

// Resolve reports every field it could not resolve, each by root.path, and
// leaves those fields absent so a caller that tolerates gaps still gets the
// rest.
func TestResolveReportsEveryMissingField(t *testing.T) {
	spec := newSpec(t, &btf.Struct{Name: "msghdr", Size: 96, Members: []btf.Member{
		field("msg_name", u64t, 0),
		field("msg_namelen", i32t, 8),
	}})

	got, err := Resolve(spec)
	if err == nil {
		t.Fatal("Resolve succeeded on a spec with almost no kernel types")
	}
	for _, path := range []string{
		"sock.__sk_common.skc_family", "sock.sk_cgrp_data.cgroup", "cgroup.kn", "kernfs_node.id",
		"tcp_sock.srtt_us", "inet_connection_sock.icsk_accept_queue.qlen", "sk_buff.sk",
	} {
		if !strings.Contains(err.Error(), path) {
			t.Errorf("error does not name %s:\n%v", path, err)
		}
	}
	wantLoc(t, got.MsgName, abi.FieldLoc{Offset: 0, Size: 8, Present: 1})
	wantLoc(t, got.MsgNamelen, abi.FieldLoc{Offset: 8, Size: 4, Present: 1})
	if got.SkFamily.Present != 0 || got.TpSrttUs.Present != 0 {
		t.Errorf("unresolved fields marked present: sk_family %+v, tp_srtt_us %+v", got.SkFamily, got.TpSrttUs)
	}
}
