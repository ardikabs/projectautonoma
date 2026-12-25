//go:build privileged

package harvest

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

const econnrefused = 111

// drainUntil polls r.Drain until match is satisfied by the events so far or
// two seconds pass, and returns every event drained.
func drainUntil(r *EventReader, match func([]abi.PrecursorEvent) bool) []abi.PrecursorEvent {
	var all []abi.PrecursorEvent
	deadline := time.Now().Add(2 * time.Second)
	for {
		all = append(all, r.Drain()...)
		if match(all) || time.Now().After(deadline) {
			return all
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func eventReaderGoroutines() int {
	buf := make([]byte, 1<<20)
	stacks := string(buf[:runtime.Stack(buf, true)])
	return strings.Count(stacks, "(*EventReader).run")
}

func TestEventReader(t *testing.T) {
	coll := loadSensors(t)
	r, err := NewEventReader(coll)
	if err != nil {
		t.Fatalf("NewEventReader: %v", err)
	}
	t.Cleanup(func() { r.Close() })

	if got := r.Drain(); len(got) != 0 {
		t.Fatalf("Drain before any event = %+v, want none", got)
	}

	q := freePort(t)
	_, err = net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", q))
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial closed port %d: %v, want ECONNREFUSED", q, err)
	}

	isRefused := func(ev abi.PrecursorEvent) bool {
		return ev.SignalKind == abi.SignalConnectFailure && int(ev.RemotePort) == q
	}
	events := drainUntil(r, func(evs []abi.PrecursorEvent) bool {
		for _, ev := range evs {
			if isRefused(ev) {
				return true
			}
		}
		return false
	})
	var matched []abi.PrecursorEvent
	for _, ev := range events {
		if isRefused(ev) {
			matched = append(matched, ev)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("%d connect-failure events for port %d in %+v, want 1", len(matched), q, events)
	}
	ev := matched[0]
	if ev.ReasonCode != econnrefused || ev.Direction != abi.DirectionEgress || ev.Protocol != ipprotoTCP || ev.KtimeNs == 0 {
		t.Errorf("event %+v: want reason_code %d, direction %d, protocol %d, ktime_ns > 0", ev, econnrefused, abi.DirectionEgress, ipprotoTCP)
	}

	// Drain hands each event out once.
	for _, again := range r.Drain() {
		if isRefused(again) {
			t.Errorf("second Drain returned %+v again", again)
		}
	}
	if got := r.Dropped(); got != 0 {
		t.Errorf("Dropped = %d, want 0", got)
	}
	if err := r.Err(); err != nil {
		t.Errorf("Err = %v", err)
	}

	if got := eventReaderGoroutines(); got != 1 {
		t.Errorf("%d reader goroutines running, want 1", got)
	}
	if err := r.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	// Close waited for the goroutine: nothing is left behind.
	if got := eventReaderGoroutines(); got != 0 {
		t.Errorf("%d reader goroutines after Close, want 0", got)
	}
	if err := r.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if got := r.Drain(); len(got) != 0 {
		t.Errorf("Drain after Close = %+v, want none", got)
	}
}

// TestEventReaderCloseWhileIdle closes a reader whose goroutine is blocked
// waiting for the first event.
func TestEventReaderCloseWhileIdle(t *testing.T) {
	coll := loadMaps(t)
	r, err := NewEventReader(coll)
	if err != nil {
		t.Fatalf("NewEventReader: %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while the reader goroutine was idle")
	}
	if got := eventReaderGoroutines(); got != 0 {
		t.Errorf("%d reader goroutines after Close, want 0", got)
	}
}

func TestNewEventReaderRejectsWrongMap(t *testing.T) {
	coll := loadMaps(t)
	delete(coll.Maps, "PRECURSOR_EVENTS")
	if _, err := NewEventReader(coll); err == nil {
		t.Fatal("NewEventReader succeeded without PRECURSOR_EVENTS")
	}
}
