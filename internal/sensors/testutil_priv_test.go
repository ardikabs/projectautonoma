//go:build privileged

package sensors

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfload"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
	"github.com/ardikabs/projectautonoma/internal/harvest"
	"github.com/ardikabs/projectautonoma/internal/kernlayout"
)

var loopback4 = [4]byte{127, 0, 0, 1}

// udpPrograms is the optional `udp_` program group (Global Constraints).
var udpPrograms = []string{"udp_sendmsg", "udp_v6_sendmsg", "udp_recv"}

// trampolinePrefixes matches every non-tp_btf (fentry/fexit) program so
// kernels without BPF trampolines (arm64 < 6.4) can drop them optionally.
var trampolinePrefixes = []string{"udp_", "tcp_v4_", "tcp_v6_", "tcp_sendmsg", "tcp_conn_"}

// sensorFixture is the loaded production object with its programs attached,
// read through the real harvester and event reader.
type sensorFixture struct {
	objs      *bpfload.Objects
	harvester *harvest.Harvester
	events    *harvest.EventReader
	// flows accumulates every harvested record, so a key keeps its totals
	// across several harvests.
	flows map[abi.FlowKey]abi.FlowMetrics
}

// loadSensors loads the production object with the running kernel's layout
// and attaches every program the kernel allows (trampoline programs optional,
// skb_drop omitted unless requested via loadSensorsWith). Cleanup closes it.
func loadSensors(t *testing.T) *sensorFixture {
	t.Helper()
	return loadSensorsWith(t, nil, nil)
}

// loadSensorsWith is loadSensors with optional hooks to adjust ReceptorConfig
// and bpfload.Options before instantiation.
func loadSensorsWith(t *testing.T, tuneCfg func(*abi.ReceptorConfig), tuneOpts func(*bpfload.Options)) *sensorFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatalf("load kernel BTF: %v", err)
	}
	layout, err := kernlayout.Resolve(kspec)
	if err != nil {
		t.Fatalf("resolve kernel layout:\n%v", err)
	}
	spec, err := bpfload.ParseSpec(bpfobj.Receptord())
	if err != nil {
		t.Fatal(err)
	}
	cfg := abi.ReceptorConfig{Layout: layout}
	if tuneCfg != nil {
		tuneCfg(&cfg)
	}
	opts := bpfload.Options{OptionalPrefixes: trampolinePrefixes}
	if tuneOpts != nil {
		tuneOpts(&opts)
	}
	objs, err := bpfload.InstantiateWith(spec, cfg, opts)
	if err != nil {
		t.Fatalf("instantiate production object: %v", err)
	}
	t.Cleanup(func() {
		if err := objs.Close(); err != nil {
			t.Errorf("close objects: %v", err)
		}
	})
	h, err := harvest.NewHarvester(objs.Collection)
	if err != nil {
		t.Fatalf("new harvester: %v", err)
	}
	events, err := harvest.NewEventReader(objs.Collection)
	if err != nil {
		t.Fatalf("new event reader: %v", err)
	}
	// Registered after objs.Close, so it runs before it.
	t.Cleanup(func() {
		if err := events.Close(); err != nil {
			t.Errorf("close event reader: %v", err)
		}
	})
	return &sensorFixture{objs: objs, harvester: h, events: events, flows: map[abi.FlowKey]abi.FlowMetrics{}}
}

// requireTrampolines fails unless all fentry/fexit programs are attached.
func (f *sensorFixture) requireTrampolines(t *testing.T, names ...string) {
	t.Helper()
	if len(f.objs.Skipped) != 0 {
		t.Fatalf("optional programs %v skipped: this kernel cannot attach them", f.objs.Skipped)
	}
	for _, name := range names {
		if f.objs.Collection.Programs[name] == nil {
			t.Fatalf("program %s not loaded", name)
		}
	}
}

// requireUDP fails the test unless every `udp_` program is loaded and
// attached: the UDP tests need the group, so a kernel that cannot attach it
// (fentry) fails them rather than skipping.
func (f *sensorFixture) requireUDP(t *testing.T) {
	t.Helper()
	if len(f.objs.Skipped) != 0 {
		t.Fatalf("optional programs %v skipped: this kernel cannot attach them", f.objs.Skipped)
	}
	for _, name := range udpPrograms {
		if f.objs.Collection.Programs[name] == nil {
			t.Fatalf("program %s not loaded", name)
		}
	}
}

// drain runs one Harvest and merges its flows into f.flows. A single Harvest
// returns only what the kernel wrote to the epoch map it just left, so
// callers poll through collect.
func (f *sensorFixture) drain(t *testing.T) map[abi.FlowKey]abi.FlowMetrics {
	t.Helper()
	_, flows, err := f.harvester.Harvest()
	if err != nil {
		t.Fatalf("Harvest: %v", err)
	}
	for _, fl := range flows {
		f.flows[fl.Key] = harvest.Reduce([]abi.FlowMetrics{f.flows[fl.Key], fl.Metrics})
	}
	return f.flows
}

// collect harvests until done reports true or two seconds pass, and returns
// everything harvested.
func (f *sensorFixture) collect(t *testing.T, done func(map[abi.FlowKey]abi.FlowMetrics) bool) map[abi.FlowKey]abi.FlowMetrics {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		flows := f.drain(t)
		if done(flows) || time.Now().After(deadline) {
			for k, v := range flows {
				t.Logf("flow %+v: %+v", k, v)
			}
			return flows
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// readEvents returns the precursor events that match, drained over the next
// timeout. It always waits the full timeout, so a duplicate event shows up.
func (f *sensorFixture) readEvents(t *testing.T, timeout time.Duration, match func(abi.PrecursorEvent) bool) []abi.PrecursorEvent {
	t.Helper()
	var out []abi.PrecursorEvent
	deadline := time.Now().Add(timeout)
	for {
		for _, ev := range f.events.Drain() {
			if match(ev) {
				t.Logf("event %+v", ev)
				out = append(out, ev)
			}
		}
		if !time.Now().Before(deadline) {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// selfCgroupID returns the cgroup v2 id of this process: the inode number of
// its directory under /sys/fs/cgroup, which is the kernfs node id.
func selfCgroupID(t *testing.T) uint64 {
	t.Helper()
	f, err := os.Open("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var path string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if p, ok := strings.CutPrefix(sc.Text(), "0::"); ok {
			path = p
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if path == "" {
		t.Fatal("no cgroup v2 entry (0::) in /proc/self/cgroup")
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join("/sys/fs/cgroup", path), &st); err != nil {
		t.Fatalf("stat own cgroup: %v", err)
	}
	return st.Ino
}

func v4Mapped(a [4]byte) [16]byte {
	var ip [16]byte
	ip[10], ip[11] = 0xff, 0xff
	copy(ip[12:], a[:])
	return ip
}

// freePort returns a TCP port on 127.0.0.1 that nothing is bound to.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// acceptOne accepts one connection on ln in the background.
func acceptOne(ln net.Listener) <-chan net.Conn {
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(ch)
			return
		}
		ch <- c
	}()
	return ch
}

func accepted(t *testing.T, ch <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c, ok := <-ch:
		if !ok {
			t.Fatal("accept failed")
		}
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("accept timed out")
	}
	return nil
}
