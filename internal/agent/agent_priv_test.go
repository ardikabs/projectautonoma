//go:build privileged

package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"google.golang.org/grpc"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfload"
)

// sensorPrograms are the production program names.
var sensorPrograms = []string{
	"skb_drop", "tcp_conn_req", "tcp_probe", "tcp_retransmit", "tcp_sendmsg",
	"tcp_set_state", "tcp_v4_conn_in", "tcp_v4_connect", "tcp_v4_syn_recv",
	"tcp_v6_conn_in", "tcp_v6_connect", "tcp_v6_syn_recv", "udp_recv",
	"udp_sendmsg", "udp_v6_sendmsg",
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}
}

// loadedSensors returns the names of the loaded programs that are receptord
// sensors: tcp_set_state, tcp_probe and the udp_ group.
func loadedSensors(t *testing.T) []string {
	t.Helper()
	var names []string
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			slices.Sort(names)
			return names
		}
		if err != nil {
			t.Fatalf("ProgramGetNextID(%d): %v", id, err)
		}
		id = next
		prog, err := ebpf.NewProgramFromID(id)
		if errors.Is(err, os.ErrNotExist) {
			continue // freed between the two calls
		}
		if err != nil {
			t.Fatalf("NewProgramFromID(%d): %v", id, err)
		}
		info, err := prog.Info()
		prog.Close()
		if err != nil {
			t.Fatalf("program %d info: %v", id, err)
		}
		if strings.HasPrefix(info.Name, "tcp_") || strings.HasPrefix(info.Name, "udp_") || info.Name == "skb_drop" {
			names = append(names, info.Name)
		}
	}
}

// requireNoSensors fails unless no sensor program is loaded. The kernel frees
// a tracing program's trampoline asynchronously (about 1 s on 6.8), so poll.
func requireNoSensors(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		left := loadedSensors(t)
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sensor programs still loaded: %v", left)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// selfCgroupID returns the cgroup v2 id of this process: the inode number of
// its directory under /sys/fs/cgroup.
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

// fakeNucleus is an in-process NucleusIngress on a loopback port that keeps
// every batch it receives.
type fakeNucleus struct {
	autonomav1.UnimplementedNucleusIngressServer

	mu  sync.Mutex
	got []*autonomav1.ReceptorTelemetryBatch
}

func newFakeNucleus(t *testing.T) (*fakeNucleus, string) {
	t.Helper()
	lis, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := &fakeNucleus{}
	srv := grpc.NewServer()
	autonomav1.RegisterNucleusIngressServer(srv, n)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return n, lis.Addr().String()
}

func (n *fakeNucleus) StreamTelemetry(s grpc.BidiStreamingServer[autonomav1.ReceptorTelemetryBatch, autonomav1.NucleusDirective]) error {
	for {
		b, err := s.Recv()
		if err != nil {
			return err
		}
		n.mu.Lock()
		n.got = append(n.got, b)
		n.mu.Unlock()
	}
}

// batches returns the batches received from index from on.
func (n *fakeNucleus) batches(from int) []*autonomav1.ReceptorTelemetryBatch {
	n.mu.Lock()
	defer n.mu.Unlock()
	if from >= len(n.got) {
		return nil
	}
	return slices.Clone(n.got[from:])
}

func (n *fakeNucleus) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.got)
}

// tcpExchange connects to a fresh loopback listener, has it echo a message
// and returns the listener's port.
func tcpExchange(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("receptord end-to-end")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, len(msg))); err != nil {
		t.Fatal(err)
	}
	c.Close()
	<-done
	return ln.Addr().(*net.TCPAddr).Port
}

// udpSend sends datagrams from an unbound socket to a fresh loopback
// listener and returns the listener's port.
func udpSend(t *testing.T) int {
	t.Helper()
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	port := srv.LocalAddr().(*net.UDPAddr).Port
	c, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 3 {
		if _, err := c.Write(make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
	}
	return port
}

// syncBuffer is a bytes.Buffer safe for the concurrent writes of a logger.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// agentRun is one Run of the agent against a fake nucleus.
type agentRun struct {
	nucleus *fakeNucleus
	cancel  context.CancelFunc
	runErr  chan error
	logs    *syncBuffer
}

// startAgent runs the agent with a 200 ms interval and waits for its first
// batch, which means the sensors are attached and streaming. opts adjust the
// Config before the run.
func startAgent(t *testing.T, opts ...func(*Config)) *agentRun {
	t.Helper()
	requireNoSensors(t)
	nucleus, addr := newFakeNucleus(t)
	ctx, cancel := context.WithCancel(context.Background())
	a := &agentRun{nucleus: nucleus, cancel: cancel, runErr: make(chan error, 1), logs: &syncBuffer{}}
	t.Cleanup(cancel)
	cfg := Config{
		NucleusAddr:   addr,
		NodeName:      "test-node",
		CgroupRoot:    "/sys/fs/cgroup",
		FlushInterval: 200 * time.Millisecond,
		Insecure:      true,
		Logger:        slog.New(slog.NewTextHandler(io.MultiWriter(a.logs, t.Output()), nil)),
	}
	for _, o := range opts {
		o(&cfg)
	}
	go func() { a.runErr <- Run(ctx, cfg) }()

	deadline := time.Now().Add(15 * time.Second)
	for nucleus.count() == 0 {
		select {
		case err := <-a.runErr:
			t.Fatalf("Run returned before the first batch: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("no batch within 15 s of start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return a
}

// stop cancels the run, which must return nil within 5 s and leave no
// sensor program loaded.
func (a *agentRun) stop(t *testing.T) {
	t.Helper()
	a.cancel()
	select {
	case err := <-a.runErr:
		if err != nil {
			t.Fatalf("Run after cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5 s of cancel")
	}
	requireNoSensors(t)
}

// egressTotals is the sum over windows of this process's EGRESS records to
// one remote port.
type egressTotals struct {
	records            int
	txPackets, txBytes uint64
	connectSuccesses   uint64
	health             *autonomav1.ReceptorSelfHealth // of a batch with such a record
}

// observed is what the batches received so far carried.
type observed struct {
	tcp, udp egressTotals
	// udpRecords counts UDP records of any workload and direction.
	udpRecords int
}

// observe reads the batches from index *from on into o: the EGRESS records
// of cgroup cg to tcpPort and udpPort.
func (a *agentRun) observe(t *testing.T, o *observed, from *int, cg uint64, tcpPort, udpPort int) {
	t.Helper()
	for _, b := range a.nucleus.batches(*from) {
		*from++
		if b.GetNodeName() != "test-node" || b.GetKernelRelease() == "" || b.GetBootTimeUnixNs() == 0 {
			t.Errorf("batch header node %q kernel %q boot time %d", b.GetNodeName(), b.GetKernelRelease(), b.GetBootTimeUnixNs())
		}
		for _, w := range b.GetWorkloads() {
			for _, f := range w.GetFlows() {
				if f.GetProtocol() == autonomav1.Protocol_PROTOCOL_UDP {
					o.udpRecords++
				}
				if w.GetCgroupId() != cg || f.GetDirection() != autonomav1.Direction_DIRECTION_EGRESS || f.GetLocalPort() != 0 {
					continue
				}
				if w.GetCgroupPath() == "" {
					t.Errorf("own cgroup %d snapshot has no cgroup_path", cg)
				}
				var tot *egressTotals
				switch {
				case f.GetProtocol() == autonomav1.Protocol_PROTOCOL_TCP && f.GetRemotePort() == uint32(tcpPort):
					tot = &o.tcp
				case f.GetProtocol() == autonomav1.Protocol_PROTOCOL_UDP && f.GetRemotePort() == uint32(udpPort):
					tot = &o.udp
				default:
					continue
				}
				t.Logf("record %v", f)
				tot.records++
				tot.txPackets += f.GetTxPackets()
				tot.txBytes += f.GetTxBytes()
				tot.connectSuccesses += uint64(f.GetConnectSuccesses())
				tot.health = b.GetSelfHealth()
			}
		}
	}
}

// wantProgramsLoaded fails unless exactly want (sorted) are the loaded
// sensor programs.
func wantProgramsLoaded(t *testing.T, want []string) {
	t.Helper()
	if got := loadedSensors(t); !slices.Equal(got, want) {
		t.Fatalf("loaded sensor programs %v, want %v", got, want)
	}
}

// defaultFlowCapacity is the NFR-4 capacity of the default budget on this
// machine: 32768 unless it has more than 28 possible CPUs.
func defaultFlowCapacity(t *testing.T) uint32 {
	t.Helper()
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := flowMapEntries(32768, DefaultFlowMapMemBudget, cpus)
	return n
}

func checkHealth(t *testing.T, h *autonomav1.ReceptorSelfHealth) {
	t.Helper()
	if want := defaultFlowCapacity(t); h.GetFlowMapCapacity() != want {
		t.Errorf("self_health flow_map_capacity %d, want %d", h.GetFlowMapCapacity(), want)
	}
	if h.GetTrackedCgroups() == 0 || h.GetActiveFlowEntries() == 0 {
		t.Errorf("self_health %v: want tracked cgroups and flow entries", h)
	}
}

// withoutFentry replaces instantiate with one that loads the sensors as a
// kernel that cannot attach fentry programs would (arm64 below 6.4,
// docs/phase0-gate.md): such a program is skipped when opts marks it
// optional, by the same prefix rule as bpfload, and fails the load as
// unsupported otherwise. The tp_btf programs load and attach for real.
func withoutFentry(t *testing.T) {
	t.Helper()
	real := instantiate
	t.Cleanup(func() { instantiate = real })
	instantiate = func(spec *ebpf.CollectionSpec, cfg abi.ReceptorConfig, opts bpfload.Options) (*bpfload.Objects, error) {
		spec = spec.Copy()
		var skipped []string
		for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
			at := spec.Programs[name].AttachType
			if at != ebpf.AttachTraceFEntry && at != ebpf.AttachTraceFExit {
				continue
			}
			optional := slices.ContainsFunc(opts.OptionalPrefixes, func(p string) bool {
				return p != "" && strings.HasPrefix(name, p)
			})
			if !optional {
				return nil, fmt.Errorf("attach program %s: %w", name, ebpf.ErrNotSupported)
			}
			delete(spec.Programs, name)
			skipped = append(skipped, name)
		}
		objs, err := real(spec, cfg, opts)
		if err != nil {
			return nil, err
		}
		objs.Skipped = append(objs.Skipped, skipped...)
		slices.Sort(objs.Skipped)
		return objs, nil
	}
}

func TestAgentEndToEndLocal(t *testing.T) {
	requireRoot(t)
	cg := selfCgroupID(t)

	t.Run("AllSensors", func(t *testing.T) {
		a := startAgent(t)
		wantProgramsLoaded(t, slices.Sorted(slices.Values(sensorPrograms)))

		from := a.nucleus.count()
		tcpPort := tcpExchange(t)
		udpPort := udpSend(t)
		t.Logf("own cgroup %d, TCP port %d, UDP port %d", cg, tcpPort, udpPort)

		var o observed
		deadline := time.Now().Add(3 * time.Second)
		for o.tcp.connectSuccesses < 1 || o.udp.txPackets < 3 {
			if time.Now().After(deadline) {
				t.Fatalf("within 3 s: EGRESS TCP to port %d %+v, EGRESS UDP to port %d %+v", tcpPort, o.tcp, udpPort, o.udp)
			}
			a.observe(t, &o, &from, cg, tcpPort, udpPort)
			time.Sleep(20 * time.Millisecond)
		}
		if o.udp.txPackets != 3 || o.udp.txBytes != 300 {
			t.Errorf("EGRESS UDP tx_packets %d tx_bytes %d, want 3 and 300", o.udp.txPackets, o.udp.txBytes)
		}
		if o.tcp.connectSuccesses != 1 {
			t.Errorf("EGRESS TCP connect_successes %d, want 1", o.tcp.connectSuccesses)
		}
		checkHealth(t, o.udp.health)
		a.stop(t)
	})

	// Review Focus 5: a kernel without fentry/fexit trampolines runs the
	// tp_btf sensors only, reports the skipped optional groups, and keeps streaming.
	t.Run("WithoutFentry", func(t *testing.T) {
		withoutFentry(t)
		a := startAgent(t)
		wantProgramsLoaded(t, []string{"skb_drop", "tcp_probe", "tcp_retransmit", "tcp_set_state"})

		from := a.nucleus.count()
		tcpPort := tcpExchange(t)
		udpPort := udpSend(t)

		var o observed
		deadline := time.Now().Add(3 * time.Second)
		for o.tcp.connectSuccesses < 1 {
			if time.Now().After(deadline) {
				t.Fatalf("within 3 s: EGRESS TCP to port %d %+v", tcpPort, o.tcp)
			}
			a.observe(t, &o, &from, cg, tcpPort, udpPort)
			time.Sleep(20 * time.Millisecond)
		}
		// Two more windows, so a UDP record would have had time to arrive.
		time.Sleep(500 * time.Millisecond)
		a.observe(t, &o, &from, cg, tcpPort, udpPort)
		if o.tcp.connectSuccesses != 1 {
			t.Errorf("EGRESS TCP connect_successes %d, want 1", o.tcp.connectSuccesses)
		}
		if o.udpRecords != 0 {
			t.Errorf("%d UDP records without the udp sensors, want none", o.udpRecords)
		}
		checkHealth(t, o.tcp.health)

		logs := a.logs.String()
		wantSkipped := []string{
			"tcp_conn_req", "tcp_sendmsg", "tcp_v4_conn_in", "tcp_v4_connect",
			"tcp_v4_syn_recv", "tcp_v6_conn_in", "tcp_v6_connect", "tcp_v6_syn_recv",
			"udp_recv", "udp_sendmsg", "udp_v6_sendmsg",
		}
		for _, name := range wantSkipped {
			if !strings.Contains(logs, `msg="optional sensor skipped: the kernel cannot attach it" program=`+name) {
				t.Errorf("no skip warning for %s in the log", name)
			}
		}
		if !strings.Contains(logs, `skipped="[`+strings.Join(wantSkipped, " ")+`]"`) {
			t.Errorf("startup summary does not list the skipped programs:\n%s", logs)
		}
		a.stop(t)
	})
}

// maxMapID is the highest map id the kernel has handed out so far; ids only
// grow, so a map with a higher one was created later.
func maxMapID(t *testing.T) ebpf.MapID {
	t.Helper()
	var last ebpf.MapID
	for id := ebpf.MapID(0); ; {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return last
		}
		if err != nil {
			t.Fatalf("MapGetNextID(%d): %v", id, err)
		}
		id, last = next, next
	}
}

// flowMapsAfter returns name -> max_entries of the FLOW_STATS_ maps with an
// id above after.
func flowMapsAfter(t *testing.T, after ebpf.MapID) map[string][]uint32 {
	t.Helper()
	got := map[string][]uint32{}
	for id := after; ; {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return got
		}
		if err != nil {
			t.Fatalf("MapGetNextID(%d): %v", id, err)
		}
		id = next
		m, err := ebpf.NewMapFromID(id)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("NewMapFromID(%d): %v", id, err)
		}
		info, err := m.Info()
		m.Close()
		if err != nil {
			t.Fatalf("map %d info: %v", id, err)
		}
		if strings.HasPrefix(info.Name, "FLOW_STATS_") {
			got[info.Name] = append(got[info.Name], info.MaxEntries)
		}
	}
}

// NFR-4: --flow-map-mem-budget sizes both epoch maps, and flow_map_capacity
// reports the size the kernel created them with.
func TestAgentFlowMapBudget(t *testing.T) {
	requireRoot(t)
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	const want = 2048
	budget := uint64(want) * flowEntryBytes * uint64(cpus)
	if got, floored := flowMapEntries(32768, budget, cpus); got != want || floored {
		t.Fatalf("flowMapEntries for the test budget = %d (floored %v), want %d", got, floored, want)
	}

	before := maxMapID(t)
	a := startAgent(t, func(c *Config) { c.FlowMapMemBudget = budget })
	maps := flowMapsAfter(t, before)
	for _, name := range flowMapNames {
		if got := maps[name]; !slices.Equal(got, []uint32{want}) {
			t.Errorf("loaded %s max_entries %v, want [%d]", name, got, want)
		}
	}
	for _, b := range a.nucleus.batches(0) {
		if got := b.GetSelfHealth().GetFlowMapCapacity(); got != want {
			t.Errorf("self_health flow_map_capacity %d, want %d", got, want)
		}
	}
	a.stop(t)
	logs := a.logs.String()
	if !strings.Contains(logs, fmt.Sprintf("flow_map_capacity=%d flow_map_mem_budget=%d possible_cpus=%d", want, budget, cpus)) {
		t.Errorf("startup summary lacks the flow map sizing:\n%s", logs)
	}
	if strings.Contains(logs, "level=WARN msg=\"flow map memory budget") {
		t.Errorf("a budget above the minimum logged the floor warning")
	}
}
