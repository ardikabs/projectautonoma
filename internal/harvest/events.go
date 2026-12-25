package harvest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

// eventBufferSize bounds the precursor events held between two Drain calls.
const eventBufferSize = 4096

// eventSize is the size of one PRECURSOR_EVENTS record.
var eventSize = binary.Size(abi.PrecursorEvent{})

// decodeEvent decodes one ring buffer record.
func decodeEvent(raw []byte) (abi.PrecursorEvent, error) {
	var ev abi.PrecursorEvent
	if len(raw) != eventSize {
		return ev, fmt.Errorf("precursor event is %d bytes, want %d", len(raw), eventSize)
	}
	if _, err := binary.Decode(raw, binary.NativeEndian, &ev); err != nil {
		return ev, fmt.Errorf("decode precursor event: %w", err)
	}
	return ev, nil
}

// eventBuffer is a bounded FIFO of events. When it is full the newest event
// is dropped, so a stalled consumer keeps the oldest events, which are the
// ones closest to the cause.
type eventBuffer struct {
	mu     sync.Mutex
	events []abi.PrecursorEvent
	limit  int
	drops  atomic.Uint64
}

func newEventBuffer(limit int) *eventBuffer {
	return &eventBuffer{limit: limit}
}

// add appends ev, or counts it as dropped when the buffer is full.
func (b *eventBuffer) add(ev abi.PrecursorEvent) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.events) >= b.limit {
		b.drops.Add(1)
		return false
	}
	b.events = append(b.events, ev)
	return true
}

// drain returns the buffered events, oldest first, and empties the buffer.
func (b *eventBuffer) drain() []abi.PrecursorEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.events
	b.events = nil
	return out
}

func (b *eventBuffer) dropped() uint64 { return b.drops.Load() }

// EventReader moves precursor events (PRECURSOR_EVENTS) out of the kernel
// ring buffer as they arrive, so BPF never finds the ring full because the
// agent loop is busy. A goroutine reads the ring into a bounded buffer
// (4096 events); Drain empties that buffer without blocking.
type EventReader struct {
	rd   *ringbuf.Reader
	buf  *eventBuffer
	done chan struct{} // closed when the reader goroutine has returned

	closeOnce sync.Once
	closeErr  error

	mu  sync.Mutex
	err error
}

// NewEventReader starts reading PRECURSOR_EVENTS of coll. The caller keeps
// ownership of coll and must Close the reader before closing it.
func NewEventReader(coll *ebpf.Collection) (*EventReader, error) {
	m := coll.Maps["PRECURSOR_EVENTS"]
	if m == nil {
		return nil, errors.New("collection has no PRECURSOR_EVENTS map")
	}
	rd, err := ringbuf.NewReader(m)
	if err != nil {
		return nil, fmt.Errorf("open PRECURSOR_EVENTS reader: %w", err)
	}
	r := &EventReader{rd: rd, buf: newEventBuffer(eventBufferSize), done: make(chan struct{})}
	go r.run()
	return r, nil
}

// run reads the ring buffer until it is closed or fails.
func (r *EventReader) run() {
	defer close(r.done)
	var rec ringbuf.Record
	for {
		if err := r.rd.ReadInto(&rec); err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) {
				r.mu.Lock()
				r.err = fmt.Errorf("read PRECURSOR_EVENTS: %w", err)
				r.mu.Unlock()
			}
			return
		}
		ev, err := decodeEvent(rec.RawSample)
		if err != nil {
			// Not reachable with a checked ABI; count it as lost rather
			// than stop reading.
			r.buf.drops.Add(1)
			continue
		}
		r.buf.add(ev)
	}
}

// Drain returns the events received since the previous call, oldest first,
// and does not block. It still returns what was buffered before Close.
func (r *EventReader) Drain() []abi.PrecursorEvent { return r.buf.drain() }

// Dropped is the number of events lost since the reader started: dropped
// because the 4096-event buffer was full, or unreadable. Events the kernel
// could not reserve in the ring are counted by BPF in
// ReceptorCounters.RingbufDropped instead.
func (r *EventReader) Dropped() uint64 { return r.buf.dropped() }

// Err is the error that stopped the reader goroutine, or nil while it runs
// and after a plain Close. A non-nil Err means no more events will arrive.
func (r *EventReader) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// Close stops the reader and waits for its goroutine to return. It is safe
// to call more than once.
func (r *EventReader) Close() error {
	r.closeOnce.Do(func() {
		r.closeErr = r.rd.Close()
		<-r.done
	})
	return r.closeErr
}
