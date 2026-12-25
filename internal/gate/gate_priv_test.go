//go:build privileged

package gate

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfload"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
	"github.com/ardikabs/projectautonoma/internal/kernlayout"
)

// GATE_OBS slots, one per gate program (bpf/receptord-ebpf/src/gate.rs).
const (
	slotSetState   = 0
	slotTCPSendmsg = 1
	slotUDPSendmsg = 2
)

// sockBindportLock is SOCK_BINDPORT_LOCK in sk_userlocks: set when the
// socket was bound to an explicit local port (include/net/sock.h:
// SOCK_BINDADDR_LOCK = 4, SOCK_BINDPORT_LOCK = 8).
const sockBindportLock = 8

const afInet = 2

var loopback4 = [4]byte{127, 0, 0, 1}

// gateFixture is the loaded gate object and the maps the test drives.
type gateFixture struct {
	objs   *bpfload.Objects
	obs    *ebpf.Map
	target *ebpf.Map
}

// loadGate loads the gate object with the running kernel's layout and
// attaches all of its programs.
func loadGate(t *testing.T) *gateFixture {
	t.Helper()
	return loadGatePrograms(t, nil)
}

// loadGatePrograms is loadGate restricted to the programs named in keep; nil
// keeps all of them.
func loadGatePrograms(t *testing.T, keep []string) *gateFixture {
	t.Helper()
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatalf("load kernel BTF: %v", err)
	}
	layout, err := kernlayout.Resolve(kspec)
	if err != nil {
		t.Fatalf("resolve kernel layout:\n%v", err)
	}
	spec, err := bpfload.ParseSpec(bpfobj.Gate())
	if err != nil {
		t.Fatal(err)
	}
	if keep != nil {
		for name := range spec.Programs {
			if !slices.Contains(keep, name) {
				delete(spec.Programs, name)
			}
		}
	}
	objs, err := bpfload.Instantiate(spec, abi.ReceptorConfig{Layout: layout})
	if err != nil {
		t.Fatalf("instantiate gate object: %v", err)
	}
	f := &gateFixture{objs: objs}
	for name, m := range map[string]**ebpf.Map{"GATE_OBS": &f.obs, "GATE_TARGET": &f.target} {
		if *m = objs.Collection.Maps[name]; *m == nil {
			objs.Close()
			t.Fatalf("map %s not loaded", name)
		}
	}
	return f
}

func (f *gateFixture) setTarget(t *testing.T, port int) {
	t.Helper()
	if err := f.target.Put(uint32(0), uint32(port)); err != nil {
		t.Fatalf("set GATE_TARGET = %d: %v", port, err)
	}
}

func (f *gateFixture) observation(t *testing.T, slot uint32) abi.GateObservation {
	t.Helper()
	var obs abi.GateObservation
	if err := f.obs.Lookup(slot, &obs); err != nil {
		t.Fatalf("GATE_OBS[%d]: %v", slot, err)
	}
	t.Logf("GATE_OBS[%d] = %+v", slot, obs)
	return obs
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
	dir := filepath.Join("/sys/fs/cgroup", path)
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatalf("stat own cgroup: %v", err)
	}
	return st.Ino
}

// addr4 returns the bytes of a daddr4 value as the kernel stores them
// (network order in memory).
func addr4(v uint32) [4]byte {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return b
}

func v4Mapped(a [4]byte) [16]byte {
	var ip [16]byte
	ip[10], ip[11] = 0xff, 0xff
	copy(ip[12:], a[:])
	return ip
}

// sockFd runs fn with the file descriptor of c.
func sockFd(t *testing.T, c syscall.Conn, fn func(fd int)) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) { fn(int(fd)) }); err != nil {
		t.Fatal(err)
	}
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

func TestGateFieldReads(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}
	cgid := selfCgroupID(t)
	t.Logf("own cgroup id %d", cgid)

	f := loadGate(t)
	closed := false
	defer func() {
		if !closed {
			f.objs.Close()
		}
	}()

	events, err := ringbuf.NewReader(f.objs.Collection.Maps["PRECURSOR_EVENTS"])
	if err != nil {
		t.Fatalf("ring buffer reader: %v", err)
	}
	defer events.Close()

	// TCP: connect, send 1 KiB, let the server read it and the ACK come
	// back, send 1 KiB again.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := ln.Addr().(*net.TCPAddr).Port
	f.setTarget(t, p)

	acc := acceptOne(ln)
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := accepted(t, acc)
	defer server.Close()
	clientPort := client.LocalAddr().(*net.TCPAddr).Port

	payload := make([]byte, 1024)
	buf := make([]byte, len(payload))
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatal(err)
	}

	obs0 := f.observation(t, slotSetState)
	if obs0.Hits < 1 {
		t.Fatalf("gate_set_state never matched the connection to port %d", p)
	}
	if obs0.CgroupID != cgid {
		t.Errorf("set_state cgroup_id = %d, want %d", obs0.CgroupID, cgid)
	}
	if obs0.Family != afInet {
		t.Errorf("set_state family = %d, want %d", obs0.Family, afInet)
	}
	if int(obs0.Dport) != p {
		t.Errorf("set_state dport = %d, want %d", obs0.Dport, p)
	}
	if int(obs0.Num) != clientPort {
		t.Errorf("set_state num = %d, want the client's local port %d", obs0.Num, clientPort)
	}
	if got := addr4(obs0.Daddr4); got != loopback4 {
		t.Errorf("set_state daddr4 = %v, want %v", got, loopback4)
	}
	if obs0.Userlocks&sockBindportLock != 0 {
		t.Errorf("set_state userlocks = %#x, SOCK_BINDPORT_LOCK set on an unbound client", obs0.Userlocks)
	}

	obs1 := f.observation(t, slotTCPSendmsg)
	if obs1.Hits < 1 {
		t.Fatalf("gate_tcp_sendmsg never matched the connection to port %d", p)
	}
	if obs1.SrttUs < 1 {
		t.Errorf("tcp_sendmsg srtt_us = %d, want >= 1", obs1.SrttUs)
	}
	if obs1.BytesAcked < 1024 {
		t.Errorf("tcp_sendmsg bytes_acked = %d, want >= 1024", obs1.BytesAcked)
	}
	if obs1.SegsOut < 3 {
		t.Errorf("tcp_sendmsg segs_out = %d, want >= 3", obs1.SegsOut)
	}
	if obs1.SndWnd == 0 {
		t.Error("tcp_sendmsg snd_wnd = 0, want > 0")
	}
	if obs1.RcvWnd == 0 {
		t.Error("tcp_sendmsg rcv_wnd = 0, want > 0")
	}
	if obs1.CgroupID != obs0.CgroupID {
		t.Errorf("tcp_sendmsg cgroup_id = %d, want set_state's %d", obs1.CgroupID, obs0.CgroupID)
	}

	t.Run("FlowStats", func(t *testing.T) {
		var (
			key    abi.FlowKey
			values []abi.FlowMetrics
			found  bool
		)
		it := f.objs.Collection.Maps["FLOW_STATS_0"].Iterate()
		for it.Next(&key, &values) {
			t.Logf("FLOW_STATS_0 key %+v", key)
			if key.CgroupID == obs0.CgroupID && int(key.RemotePort) == p && key.Direction == abi.DirectionEgress {
				found = true
				if key.RemoteIP != v4Mapped(loopback4) || key.LocalPort != 0 || key.Protocol != 6 || key.Family != afInet {
					t.Errorf("FLOW_STATS_0 key %+v: want remote ::ffff:127.0.0.1, local_port 0, TCP, AF_INET", key)
				}
			}
		}
		if err := it.Err(); err != nil {
			t.Fatalf("iterate FLOW_STATS_0: %v", err)
		}
		if !found {
			t.Errorf("FLOW_STATS_0 has no key with cgroup_id %d, remote_port %d, direction egress", obs0.CgroupID, p)
		}
	})

	t.Run("PrecursorEvent", func(t *testing.T) {
		events.SetDeadline(time.Now().Add(2 * time.Second))
		rec, err := events.Read()
		if err != nil {
			t.Fatalf("read PRECURSOR_EVENTS: %v", err)
		}
		if len(rec.RawSample) != 48 {
			t.Fatalf("event is %d bytes, want 48", len(rec.RawSample))
		}
		var ev abi.PrecursorEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &ev); err != nil {
			t.Fatal(err)
		}
		t.Logf("PRECURSOR_EVENTS %+v", ev)
		if ev.SignalKind != abi.SignalConnectFailure {
			t.Errorf("event signal_kind = %d, want %d", ev.SignalKind, abi.SignalConnectFailure)
		}
		if ev.CgroupID != obs0.CgroupID || int(ev.RemotePort) != p {
			t.Errorf("event cgroup_id %d remote_port %d, want %d and %d", ev.CgroupID, ev.RemotePort, obs0.CgroupID, p)
		}

		events.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if rec, err := events.Read(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("second event %v (err %v), want exactly one", rec.RawSample, err)
		}
	})

	t.Run("SockCtx", func(t *testing.T) {
		sockFd(t, client.(*net.TCPConn), func(fd int) {
			var ctx abi.SockCtx
			if err := f.objs.Collection.Maps["SOCK_CTX"].Lookup(uint32(fd), &ctx); err != nil {
				t.Fatalf("SOCK_CTX lookup by the client's fd: %v", err)
			}
			t.Logf("SOCK_CTX %+v", ctx)
			if int(ctx.Key.RemotePort) != p {
				t.Errorf("SOCK_CTX key.remote_port = %d, want %d", ctx.Key.RemotePort, p)
			}
		})
	})

	// Bitfield: a client bound to an explicit port has SOCK_BINDPORT_LOCK
	// in sk_userlocks, a bitfield on some kernels and a u8 on others.
	t.Run("Userlocks", func(t *testing.T) {
		r := freePort(t)
		acc := acceptOne(ln)
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(loopback4[:]), Port: r}}
		bound, err := d.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer bound.Close()
		accepted(t, acc).Close()

		obs := f.observation(t, slotSetState)
		if obs.Hits < 2 {
			t.Errorf("set_state hits = %d after the second connection, want >= 2", obs.Hits)
		}
		if int(obs.Num) != r {
			t.Errorf("set_state num = %d, want the bound port %d", obs.Num, r)
		}
		if obs.Userlocks&sockBindportLock == 0 {
			t.Errorf("set_state userlocks = %#x, SOCK_BINDPORT_LOCK not set on a bound client", obs.Userlocks)
		}
	})

	// UDP: one sendto from an unbound socket.
	t.Run("UDP", func(t *testing.T) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		q := pc.LocalAddr().(*net.UDPAddr).Port
		f.setTarget(t, q)

		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.Sendto(fd, []byte("gate"), 0, &unix.SockaddrInet4{Port: q, Addr: loopback4}); err != nil {
			t.Fatalf("sendto 127.0.0.1:%d: %v", q, err)
		}

		obs := f.observation(t, slotUDPSendmsg)
		if obs.Hits < 1 {
			t.Fatalf("gate_udp_sendmsg never matched the datagram to port %d", q)
		}
		if int(obs.Dport) != q {
			t.Errorf("udp_sendmsg dport = %d, want %d", obs.Dport, q)
		}
		if got := addr4(obs.Daddr4); got != loopback4 {
			t.Errorf("udp_sendmsg daddr4 = %v, want %v", got, loopback4)
		}
		if obs.Family != afInet {
			t.Errorf("udp_sendmsg family = %d, want %d", obs.Family, afInet)
		}
		if obs.CgroupID != cgid {
			t.Errorf("udp_sendmsg cgroup_id = %d, want %d", obs.CgroupID, cgid)
		}
	})

	closed = true
	if err := f.objs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireNoGatePrograms(t)
}

// TestGateSetStateOnly runs the tp_btf probe alone. On arm64 below 6.4 the
// fentry/fexit probes cannot attach, so TestGateFieldReads fails there before
// it reads anything; this test still checks the sock, sock_cgroup_data,
// cgroup and kernfs_node reads (and the sk_userlocks bitfield) on those
// kernels.
func TestGateSetStateOnly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}
	cgid := selfCgroupID(t)

	f := loadGatePrograms(t, []string{"gate_set_state"})
	closed := false
	defer func() {
		if !closed {
			f.objs.Close()
		}
	}()
	if got := len(f.objs.Collection.Programs); got != 1 {
		t.Fatalf("%d programs loaded, want only gate_set_state", got)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := ln.Addr().(*net.TCPAddr).Port
	f.setTarget(t, p)

	dialAndCheck := func(d *net.Dialer, wantHits uint8, bound bool) {
		t.Helper()
		acc := acceptOne(ln)
		c, err := d.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		accepted(t, acc).Close()
		localPort := c.LocalAddr().(*net.TCPAddr).Port

		obs := f.observation(t, slotSetState)
		if obs.Hits < wantHits {
			t.Fatalf("set_state hits = %d, want >= %d", obs.Hits, wantHits)
		}
		if obs.CgroupID != cgid {
			t.Errorf("set_state cgroup_id = %d, want %d", obs.CgroupID, cgid)
		}
		if obs.Family != afInet {
			t.Errorf("set_state family = %d, want %d", obs.Family, afInet)
		}
		if int(obs.Dport) != p {
			t.Errorf("set_state dport = %d, want %d", obs.Dport, p)
		}
		if int(obs.Num) != localPort {
			t.Errorf("set_state num = %d, want the client's local port %d", obs.Num, localPort)
		}
		if got := addr4(obs.Daddr4); got != loopback4 {
			t.Errorf("set_state daddr4 = %v, want %v", got, loopback4)
		}
		if got := obs.Userlocks&sockBindportLock != 0; got != bound {
			t.Errorf("set_state userlocks = %#x: SOCK_BINDPORT_LOCK set = %v, want %v", obs.Userlocks, got, bound)
		}
	}

	dialAndCheck(&net.Dialer{}, 1, false)
	r := freePort(t)
	dialAndCheck(&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(loopback4[:]), Port: r}}, 2, true)

	closed = true
	if err := f.objs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireNoGatePrograms(t)
}

// gatePrograms returns the names of every loaded kernel program whose name
// starts with gate_.
func gatePrograms(t *testing.T) []string {
	t.Helper()
	var names []string
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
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
		if strings.HasPrefix(info.Name, "gate_") {
			names = append(names, info.Name)
		}
	}
}

// requireNoGatePrograms fails unless no gate_ program is loaded. Tracing
// trampolines are freed asynchronously, so poll for a few seconds.
func requireNoGatePrograms(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		left := gatePrograms(t)
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("gate programs still loaded: %v", left)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
