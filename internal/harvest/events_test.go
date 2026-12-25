package harvest

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

func TestEventBufferKeepsOldestAndCountsDrops(t *testing.T) {
	b := newEventBuffer(4)
	for i := uint64(1); i <= 6; i++ {
		accepted := b.add(abi.PrecursorEvent{KtimeNs: i})
		if want := i <= 4; accepted != want {
			t.Errorf("add event %d = %v, want %v", i, accepted, want)
		}
	}
	if got := b.dropped(); got != 2 {
		t.Errorf("dropped = %d, want 2", got)
	}
	got := b.drain()
	if len(got) != 4 {
		t.Fatalf("drain returned %d events, want 4", len(got))
	}
	for i, ev := range got {
		if ev.KtimeNs != uint64(i+1) {
			t.Errorf("event %d has ktime %d, want %d (oldest kept, in order)", i, ev.KtimeNs, i+1)
		}
	}

	// Draining makes room again; the drop counter is cumulative.
	if !b.add(abi.PrecursorEvent{KtimeNs: 7}) {
		t.Error("add after drain rejected")
	}
	if got := b.drain(); len(got) != 1 || got[0].KtimeNs != 7 {
		t.Errorf("second drain = %+v, want the one new event", got)
	}
	if got := b.dropped(); got != 2 {
		t.Errorf("dropped after drain = %d, want 2", got)
	}
	if got := b.drain(); len(got) != 0 {
		t.Errorf("drain of an empty buffer = %+v, want none", got)
	}
}

func TestEventBufferBound(t *testing.T) {
	if eventBufferSize != 4096 {
		t.Fatalf("eventBufferSize = %d, want 4096", eventBufferSize)
	}
	b := newEventBuffer(eventBufferSize)
	for i := range eventBufferSize + 3 {
		b.add(abi.PrecursorEvent{KtimeNs: uint64(i)})
	}
	if got := b.drain(); len(got) != eventBufferSize {
		t.Errorf("drain returned %d events, want %d", len(got), eventBufferSize)
	}
	if got := b.dropped(); got != 3 {
		t.Errorf("dropped = %d, want 3", got)
	}
}

func TestDecodeEvent(t *testing.T) {
	want := abi.PrecursorEvent{
		KtimeNs:    123456789,
		CgroupID:   42,
		RemoteIP:   [16]byte{10: 0xff, 11: 0xff, 12: 10, 15: 7},
		RemotePort: 8080,
		LocalPort:  34567,
		ReasonCode: 111,
		Protocol:   6,
		Direction:  abi.DirectionEgress,
		SignalKind: abi.SignalConnectFailure,
		Family:     2,
	}
	var raw bytes.Buffer
	if err := binary.Write(&raw, binary.NativeEndian, want); err != nil {
		t.Fatal(err)
	}
	if raw.Len() != 48 {
		t.Fatalf("encoded event is %d bytes, want 48", raw.Len())
	}
	got, err := decodeEvent(raw.Bytes())
	if err != nil {
		t.Fatalf("decodeEvent: %v", err)
	}
	if got != want {
		t.Errorf("decodeEvent = %+v, want %+v", got, want)
	}

	for _, n := range []int{0, 47, 49} {
		if _, err := decodeEvent(make([]byte, n)); err == nil {
			t.Errorf("decodeEvent of %d bytes succeeded, want an error", n)
		}
	}
}
