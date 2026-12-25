// Package kernlayout resolves where receptord's kernel programs find the
// kernel struct fields they read, from the BTF of the running kernel.
//
// This is the userspace offset injection of docs/SRS.md §5.4: the result is
// written into the RECEPTOR_CONFIG .rodata global before load, and the
// programs read `base + offset` with bpf_probe_read_kernel (see kread.rs in
// the BPF crate).
//
// Locations assume a little-endian kernel, which is what both supported
// architectures (x86_64 and arm64) run. BTF numbers a bitfield's bits from the
// least significant bit of its storage only on little-endian targets.
package kernlayout

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

// maxAnonDepth bounds the nesting of unnamed structs and unions that is
// searched for a member. The kernel nests them two or three deep (sock_common
// has union -> struct -> member); the bound only stops malformed BTF from
// recursing forever.
const maxAnonDepth = 8

// fieldRef names one field of abi.KernelLayout and where to find it: the
// root struct and the dotted member path below it.
type fieldRef struct {
	root, path string
	dst        func(*abi.KernelLayout) *abi.FieldLoc
}

// fieldRefs is every field of abi.KernelLayout, in its declaration order.
var fieldRefs = [...]fieldRef{
	{"sock", "__sk_common.skc_family", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkFamily }},
	{"sock", "__sk_common.skc_state", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkState }},
	{"sock", "__sk_common.skc_num", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkNum }},
	{"sock", "__sk_common.skc_dport", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkDport }},
	{"sock", "__sk_common.skc_daddr", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkDaddr }},
	{"sock", "__sk_common.skc_v6_daddr", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkV6Daddr }},
	{"sock", "sk_cgrp_data.cgroup", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkCgroup }},
	{"sock", "sk_userlocks", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkUserlocks }},
	{"sock", "sk_err", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkErr }},
	{"sock", "sk_ack_backlog", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkAckBacklog }},
	{"sock", "sk_max_ack_backlog", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkMaxAckBacklog }},
	{"sock", "sk_protocol", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkProtocol }},

	{"cgroup", "kn", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.CgroupKn }},

	{"kernfs_node", "id", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.KnID }},

	{"tcp_sock", "srtt_us", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.TpSrttUs }},
	{"tcp_sock", "snd_wnd", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.TpSndWnd }},
	{"tcp_sock", "rcv_wnd", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.TpRcvWnd }},
	{"tcp_sock", "bytes_acked", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.TpBytesAcked }},
	{"tcp_sock", "bytes_received", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.TpBytesReceived }},
	{"tcp_sock", "segs_in", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.TpSegsIn }},
	{"tcp_sock", "segs_out", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.TpSegsOut }},

	{"inet_connection_sock", "icsk_accept_queue.qlen", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.IcskAcceptQlen }},

	{"msghdr", "msg_name", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.MsgName }},
	{"msghdr", "msg_namelen", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.MsgNamelen }},

	{"sk_buff", "head", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkbHead }},
	{"sk_buff", "network_header", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkbNetworkHeader }},
	{"sk_buff", "transport_header", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkbTransportHeader }},
	{"sk_buff", "sk", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkbSk }},
	{"sk_buff", "protocol", func(l *abi.KernelLayout) *abi.FieldLoc { return &l.SkbProtocol }},
}

// Resolve resolves every field of abi.KernelLayout against spec, normally
// btf.LoadKernelSpec().
//
// If some fields cannot be resolved it still returns the layout with the rest
// filled in, together with an error that names each failed field as
// root.path. The failed fields keep Present == 0, so a caller that can do
// without them may use the layout; a caller that needs all of them checks err.
func Resolve(spec *btf.Spec) (abi.KernelLayout, error) {
	var (
		layout abi.KernelLayout
		errs   []error
	)
	for _, f := range fieldRefs {
		loc, err := ResolveField(spec, f.root, f.path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		*f.dst(&layout) = loc
	}
	return layout, errors.Join(errs...)
}

// ResolveField resolves one member of the struct root, for example
// ("sock", "sk_cgrp_data.cgroup").
//
// path is a dotted list of member names. Each name is looked up among the
// named members of the current struct first. Failing that, the unnamed
// struct and union members are searched recursively, since C makes their
// members part of the enclosing scope; named members are never entered unless
// the path names them. Typedefs and qualifiers are looked through, pointers
// are not. Offsets add up along the way.
//
// The result is the byte offset from the start of root. For a bitfield it
// also carries the bit position and width inside that byte; a bitfield that
// does not fit in one byte is an error. For any other member it carries the
// byte size (1, 2, 4, 8 or 16), with typedefs, qualifiers and arrays resolved
// and pointers counted as 8. Errors name root.path.
func ResolveField(spec *btf.Spec, root, path string) (abi.FieldLoc, error) {
	loc, err := resolve(spec, root, path)
	if err != nil {
		return abi.FieldLoc{}, fmt.Errorf("%s.%s: %w", root, path, err)
	}
	return loc, nil
}

func resolve(spec *btf.Spec, root, path string) (abi.FieldLoc, error) {
	names := strings.Split(path, ".")
	if slices.Contains(names, "") {
		return abi.FieldLoc{}, errors.New("malformed path: empty member name")
	}

	var rootType *btf.Struct
	if err := spec.TypeByName(root, &rootType); err != nil {
		return abi.FieldLoc{}, fmt.Errorf("root type: %w", err)
	}

	var (
		typ    btf.Type = rootType
		bitOff btf.Bits
		member btf.Member
	)
	for _, name := range names {
		members, ok := membersOf(typ)
		if !ok {
			return abi.FieldLoc{}, fmt.Errorf("cannot look up %q in %s: not a struct or union", name, describe(typ))
		}
		m, off, ok := findMember(members, name, 0)
		if !ok {
			return abi.FieldLoc{}, fmt.Errorf("no member %q in %s", name, describe(typ))
		}
		bitOff += off
		member = m
		typ = m.Type
	}
	return locate(member, bitOff)
}

// findMember returns the member called name, and its bit offset from the
// start of the struct that members belongs to. Named members win over
// anything inside an unnamed member.
func findMember(members []btf.Member, name string, depth int) (btf.Member, btf.Bits, bool) {
	for _, m := range members {
		if m.Name == name {
			return m, m.Offset, true
		}
	}
	if depth >= maxAnonDepth {
		return btf.Member{}, 0, false
	}
	for _, m := range members {
		if m.Name != "" {
			continue
		}
		inner, ok := membersOf(m.Type)
		if !ok {
			continue
		}
		if found, off, ok := findMember(inner, name, depth+1); ok {
			return found, m.Offset + off, true
		}
	}
	return btf.Member{}, 0, false
}

// membersOf returns the members of a struct or union, seen through typedefs
// and qualifiers.
func membersOf(typ btf.Type) ([]btf.Member, bool) {
	switch t := btf.UnderlyingType(typ).(type) {
	case *btf.Struct:
		return t.Members, true
	case *btf.Union:
		return t.Members, true
	}
	return nil, false
}

// describe renders a type for an error message: its kind and name.
func describe(typ btf.Type) string {
	switch t := btf.UnderlyingType(typ).(type) {
	case *btf.Struct:
		return "struct " + nameOrAnon(t.Name)
	case *btf.Union:
		return "union " + nameOrAnon(t.Name)
	case *btf.Pointer:
		return "pointer"
	default:
		return fmt.Sprintf("%T", t)
	}
}

func nameOrAnon(name string) string {
	if name == "" {
		return "<anonymous>"
	}
	return name
}

// locate turns the final member and its bit offset from the root into a
// FieldLoc.
func locate(m btf.Member, bitOff btf.Bits) (abi.FieldLoc, error) {
	if m.BitfieldSize > 0 {
		shift := bitOff % 8
		if shift+m.BitfieldSize > 8 {
			return abi.FieldLoc{}, fmt.Errorf("bitfield of %d bits at bit offset %d straddles a byte boundary", m.BitfieldSize, bitOff)
		}
		return abi.FieldLoc{
			Offset:   uint32(bitOff / 8),
			BitShift: uint8(shift),
			BitSize:  uint8(m.BitfieldSize),
			Size:     1,
			Present:  1,
		}, nil
	}

	if bitOff%8 != 0 {
		return abi.FieldLoc{}, fmt.Errorf("member is not a bitfield but starts at bit offset %d", bitOff)
	}
	size, err := btf.Sizeof(m.Type)
	if err != nil {
		return abi.FieldLoc{}, fmt.Errorf("member size: %w", err)
	}
	switch size {
	case 1, 2, 4, 8, 16:
	default:
		return abi.FieldLoc{}, fmt.Errorf("member size %d is not one of 1, 2, 4, 8, 16", size)
	}
	return abi.FieldLoc{Offset: uint32(bitOff / 8), Size: uint8(size), Present: 1}, nil
}
