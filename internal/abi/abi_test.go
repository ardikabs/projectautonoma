package abi

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// field is one expected struct member: its name, the offset the Go compiler
// assigned (unsafe.Offsetof), and the offset fixed by SRS §5.2 or the
// plan-local ABI table.
type field struct {
	name string
	got  uintptr
	want uintptr
}

// layout is one ABI struct: its Go size, the size fixed by the contract, and
// the offset of every member.
type layout struct {
	name     string
	size     uintptr
	wantSize uintptr
	// packedSize is binary.Size of a zero value, i.e. the sum of the member
	// sizes with no alignment padding. It equals size only if the struct has no
	// implicit padding.
	packedSize int
	fields     []field
}

func layouts() []layout {
	var (
		fk   FlowKey
		fm   FlowMetrics
		sc   SockCtx
		pe   PrecursorEvent
		rl   RateLimitState
		rc   ReceptorCounters
		fl   FieldLoc
		kl   KernelLayout
		rcfg ReceptorConfig
		g    GateObservation
	)
	return []layout{
		{"FlowKey", unsafe.Sizeof(fk), 32, binary.Size(fk), []field{
			{"CgroupID", unsafe.Offsetof(fk.CgroupID), 0},
			{"RemoteIP", unsafe.Offsetof(fk.RemoteIP), 8},
			{"RemotePort", unsafe.Offsetof(fk.RemotePort), 24},
			{"LocalPort", unsafe.Offsetof(fk.LocalPort), 26},
			{"Protocol", unsafe.Offsetof(fk.Protocol), 28},
			{"Direction", unsafe.Offsetof(fk.Direction), 29},
			{"Family", unsafe.Offsetof(fk.Family), 30},
			{"Pad", unsafe.Offsetof(fk.Pad), 31},
		}},
		{"FlowMetrics", unsafe.Sizeof(fm), 72, binary.Size(fm), []field{
			{"TxBytes", unsafe.Offsetof(fm.TxBytes), 0},
			{"RxBytes", unsafe.Offsetof(fm.RxBytes), 8},
			{"TxPackets", unsafe.Offsetof(fm.TxPackets), 16},
			{"RxPackets", unsafe.Offsetof(fm.RxPackets), 24},
			{"SrttSumUs", unsafe.Offsetof(fm.SrttSumUs), 32},
			{"SrttMinUs", unsafe.Offsetof(fm.SrttMinUs), 40},
			{"SrttMaxUs", unsafe.Offsetof(fm.SrttMaxUs), 44},
			{"SrttSamples", unsafe.Offsetof(fm.SrttSamples), 48},
			{"Retransmits", unsafe.Offsetof(fm.Retransmits), 52},
			{"ConnectAttempts", unsafe.Offsetof(fm.ConnectAttempts), 56},
			{"ConnectSuccesses", unsafe.Offsetof(fm.ConnectSuccesses), 60},
			{"ConnectFailures", unsafe.Offsetof(fm.ConnectFailures), 64},
			{"ActiveCloses", unsafe.Offsetof(fm.ActiveCloses), 68},
		}},
		{"SockCtx", unsafe.Sizeof(sc), 64, binary.Size(sc), []field{
			{"Key", unsafe.Offsetof(sc.Key), 0},
			{"LastBytesAcked", unsafe.Offsetof(sc.LastBytesAcked), 32},
			{"LastBytesReceived", unsafe.Offsetof(sc.LastBytesReceived), 40},
			{"LastSegsOut", unsafe.Offsetof(sc.LastSegsOut), 48},
			{"LastSegsIn", unsafe.Offsetof(sc.LastSegsIn), 52},
			{"Flags", unsafe.Offsetof(sc.Flags), 56},
			{"Pad", unsafe.Offsetof(sc.Pad), 60},
		}},
		{"PrecursorEvent", unsafe.Sizeof(pe), 48, binary.Size(pe), []field{
			{"KtimeNs", unsafe.Offsetof(pe.KtimeNs), 0},
			{"CgroupID", unsafe.Offsetof(pe.CgroupID), 8},
			{"RemoteIP", unsafe.Offsetof(pe.RemoteIP), 16},
			{"RemotePort", unsafe.Offsetof(pe.RemotePort), 32},
			{"LocalPort", unsafe.Offsetof(pe.LocalPort), 34},
			{"ReasonCode", unsafe.Offsetof(pe.ReasonCode), 36},
			{"Protocol", unsafe.Offsetof(pe.Protocol), 40},
			{"Direction", unsafe.Offsetof(pe.Direction), 41},
			{"SignalKind", unsafe.Offsetof(pe.SignalKind), 42},
			{"Family", unsafe.Offsetof(pe.Family), 43},
			{"Pad", unsafe.Offsetof(pe.Pad), 44},
		}},
		{"RateLimitState", unsafe.Sizeof(rl), 16, binary.Size(rl), []field{
			{"LastRefillNs", unsafe.Offsetof(rl.LastRefillNs), 0},
			{"Tokens", unsafe.Offsetof(rl.Tokens), 8},
			{"Pad", unsafe.Offsetof(rl.Pad), 12},
		}},
		{"ReceptorCounters", unsafe.Sizeof(rc), 32, binary.Size(rc), []field{
			{"RingbufDropped", unsafe.Offsetof(rc.RingbufDropped), 0},
			{"SkbEventsFiltered", unsafe.Offsetof(rc.SkbEventsFiltered), 8},
			{"SockCtxMisses", unsafe.Offsetof(rc.SockCtxMisses), 16},
			{"PrecursorRatelimited", unsafe.Offsetof(rc.PrecursorRatelimited), 24},
		}},
		{"FieldLoc", unsafe.Sizeof(fl), 8, binary.Size(fl), []field{
			{"Offset", unsafe.Offsetof(fl.Offset), 0},
			{"BitShift", unsafe.Offsetof(fl.BitShift), 4},
			{"BitSize", unsafe.Offsetof(fl.BitSize), 5},
			{"Size", unsafe.Offsetof(fl.Size), 6},
			{"Present", unsafe.Offsetof(fl.Present), 7},
		}},
		// KernelLayout is 29 FieldLoc in a fixed order; the resolver and the
		// kernel-side readers index it by position, so every slot is pinned.
		{"KernelLayout", unsafe.Sizeof(kl), 232, binary.Size(kl), []field{
			{"SkFamily", unsafe.Offsetof(kl.SkFamily), 0 * 8},
			{"SkState", unsafe.Offsetof(kl.SkState), 1 * 8},
			{"SkNum", unsafe.Offsetof(kl.SkNum), 2 * 8},
			{"SkDport", unsafe.Offsetof(kl.SkDport), 3 * 8},
			{"SkDaddr", unsafe.Offsetof(kl.SkDaddr), 4 * 8},
			{"SkV6Daddr", unsafe.Offsetof(kl.SkV6Daddr), 5 * 8},
			{"SkCgroup", unsafe.Offsetof(kl.SkCgroup), 6 * 8},
			{"SkUserlocks", unsafe.Offsetof(kl.SkUserlocks), 7 * 8},
			{"SkErr", unsafe.Offsetof(kl.SkErr), 8 * 8},
			{"SkAckBacklog", unsafe.Offsetof(kl.SkAckBacklog), 9 * 8},
			{"SkMaxAckBacklog", unsafe.Offsetof(kl.SkMaxAckBacklog), 10 * 8},
			{"SkProtocol", unsafe.Offsetof(kl.SkProtocol), 11 * 8},
			{"CgroupKn", unsafe.Offsetof(kl.CgroupKn), 12 * 8},
			{"KnID", unsafe.Offsetof(kl.KnID), 13 * 8},
			{"TpSrttUs", unsafe.Offsetof(kl.TpSrttUs), 14 * 8},
			{"TpSndWnd", unsafe.Offsetof(kl.TpSndWnd), 15 * 8},
			{"TpRcvWnd", unsafe.Offsetof(kl.TpRcvWnd), 16 * 8},
			{"TpBytesAcked", unsafe.Offsetof(kl.TpBytesAcked), 17 * 8},
			{"TpBytesReceived", unsafe.Offsetof(kl.TpBytesReceived), 18 * 8},
			{"TpSegsIn", unsafe.Offsetof(kl.TpSegsIn), 19 * 8},
			{"TpSegsOut", unsafe.Offsetof(kl.TpSegsOut), 20 * 8},
			{"IcskAcceptQlen", unsafe.Offsetof(kl.IcskAcceptQlen), 21 * 8},
			{"MsgName", unsafe.Offsetof(kl.MsgName), 22 * 8},
			{"MsgNamelen", unsafe.Offsetof(kl.MsgNamelen), 23 * 8},
			{"SkbHead", unsafe.Offsetof(kl.SkbHead), 24 * 8},
			{"SkbNetworkHeader", unsafe.Offsetof(kl.SkbNetworkHeader), 25 * 8},
			{"SkbTransportHeader", unsafe.Offsetof(kl.SkbTransportHeader), 26 * 8},
			{"SkbSk", unsafe.Offsetof(kl.SkbSk), 27 * 8},
			{"SkbProtocol", unsafe.Offsetof(kl.SkbProtocol), 28 * 8},
		}},
		{"ReceptorConfig", unsafe.Sizeof(rcfg), 240, binary.Size(rcfg), []field{
			{"Layout", unsafe.Offsetof(rcfg.Layout), 0},
			{"RatelimitRatePerSec", unsafe.Offsetof(rcfg.RatelimitRatePerSec), 232},
			{"RatelimitBurst", unsafe.Offsetof(rcfg.RatelimitBurst), 236},
		}},
		{"GateObservation", unsafe.Sizeof(g), 64, binary.Size(g), []field{
			{"CgroupID", unsafe.Offsetof(g.CgroupID), 0},
			{"BytesAcked", unsafe.Offsetof(g.BytesAcked), 8},
			{"Daddr6", unsafe.Offsetof(g.Daddr6), 16},
			{"Daddr4", unsafe.Offsetof(g.Daddr4), 32},
			{"SrttUs", unsafe.Offsetof(g.SrttUs), 36},
			{"SegsOut", unsafe.Offsetof(g.SegsOut), 40},
			{"SndWnd", unsafe.Offsetof(g.SndWnd), 44},
			{"RcvWnd", unsafe.Offsetof(g.RcvWnd), 48},
			{"Family", unsafe.Offsetof(g.Family), 52},
			{"Num", unsafe.Offsetof(g.Num), 54},
			{"Dport", unsafe.Offsetof(g.Dport), 56},
			{"Userlocks", unsafe.Offsetof(g.Userlocks), 58},
			{"Hits", unsafe.Offsetof(g.Hits), 59},
			{"Pad", unsafe.Offsetof(g.Pad), 60},
		}},
	}
}

func TestLayouts(t *testing.T) {
	for _, l := range layouts() {
		t.Run(l.name, func(t *testing.T) {
			if l.size != l.wantSize {
				t.Errorf("sizeof %s = %d, want %d", l.name, l.size, l.wantSize)
			}
			// A struct with implicit padding would have a Go size larger than
			// the sum of its members; the Rust side asserts the same property.
			if uintptr(l.packedSize) != l.size {
				t.Errorf("%s has implicit padding: sum of members = %d, sizeof = %d",
					l.name, l.packedSize, l.size)
			}
			for _, f := range l.fields {
				if f.got != f.want {
					t.Errorf("offsetof %s.%s = %d, want %d", l.name, f.name, f.got, f.want)
				}
			}
		})
	}
}

func TestSignalAndDirectionConstants(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"DirectionUnspecified", DirectionUnspecified, 0},
		{"DirectionIngress", DirectionIngress, 1},
		{"DirectionEgress", DirectionEgress, 2},
		{"SignalZeroWinLocal", SignalZeroWinLocal, 1},
		{"SignalZeroWinRemote", SignalZeroWinRemote, 2},
		{"SignalSkbDrop", SignalSkbDrop, 3},
		{"SignalListenOverflow", SignalListenOverflow, 4},
		{"SignalConnectFailure", SignalConnectFailure, 5},
		{"ListenOverflowAcceptQueue", ListenOverflowAcceptQueue, 1},
		{"ListenOverflowSynQueue", ListenOverflowSynQueue, 2},
		{"SockCtxAttemptRecorded", SockCtxAttemptRecorded, 1},
		{"SockCtxZWLocalActive", SockCtxZWLocalActive, 2},
		{"SockCtxZWRemoteActive", SockCtxZWRemoteActive, 4},
		{"SockCtxDirectionSet", SockCtxDirectionSet, 8},
		{"SockCtxInConnect", SockCtxInConnect, 16},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}
