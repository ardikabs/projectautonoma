//go:build privileged

package sensors

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfload"
	"github.com/ardikabs/projectautonoma/internal/kernlayout"
)

// TestSyncConnectErrors verifies FR-1.3 and FR-2.4 for synchronous TCP
// connect() failures before TCP_SYN_SENT (fentry/fexit tcp_v4_connect and
// tcp_v6_connect), including FR-1.1 v4-mapped de-duplication.
func TestSyncConnectErrors(t *testing.T) {
	cg := selfCgroupID(t)
	f := loadSensors(t)
	f.requireTrampolines(t, "tcp_v4_conn_in", "tcp_v4_connect", "tcp_v6_conn_in", "tcp_v6_connect")

	// Connecting TCP to a multicast address fails synchronously in
	// tcp_v4_connect / tcp_v6_connect with -ENETUNREACH before TCP_SYN_SENT.
	mcast4 := [4]byte{224, 0, 0, 1}
	mcast6 := [16]byte{0xff, 0x02, 15: 1}

	t.Run("IPv4", func(t *testing.T) {
		const port = 19401
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		err = unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: mcast4})
		if !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("connect(224.0.0.1:%d) = %v, want ENETUNREACH", port, err)
		}

		ek := abi.FlowKey{
			CgroupID:   cg,
			RemoteIP:   v4Mapped(mcast4),
			RemotePort: port,
			Protocol:   ipprotoTCP,
			Direction:  abi.DirectionEgress,
			Family:     afInet,
		}
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].ConnectFailures >= 1
		})
		m := flows[ek]
		if m.ConnectAttempts != 1 || m.ConnectFailures != 1 || m.ConnectSuccesses != 0 {
			t.Errorf("EGRESS attempts=%d failures=%d successes=%d, want 1, 1, 0",
				m.ConnectAttempts, m.ConnectFailures, m.ConnectSuccesses)
		}

		evs := f.readEvents(t, 300*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			return ev.SignalKind == abi.SignalConnectFailure && ev.RemotePort == port
		})
		if len(evs) != 1 {
			t.Fatalf("got %d connect-failure events for port %d, want 1", len(evs), port)
		}
		ev := evs[0]
		if ev.ReasonCode != uint32(unix.ENETUNREACH) || ev.Direction != abi.DirectionEgress ||
			ev.Protocol != ipprotoTCP || ev.Family != afInet || ev.CgroupID != cg ||
			ev.RemoteIP != v4Mapped(mcast4) {
			t.Errorf("unexpected event: %+v", ev)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		const port = 19402
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			t.Skipf("no AF_INET6 socket: %v", err)
		}
		defer unix.Close(fd)
		err = unix.Connect(fd, &unix.SockaddrInet6{Port: port, Addr: mcast6})
		if !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("connect([ff02::1]:%d) = %v, want ENETUNREACH", port, err)
		}

		ek := abi.FlowKey{
			CgroupID:   cg,
			RemoteIP:   mcast6,
			RemotePort: port,
			Protocol:   ipprotoTCP,
			Direction:  abi.DirectionEgress,
			Family:     afInet6,
		}
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].ConnectFailures >= 1
		})
		m := flows[ek]
		if m.ConnectAttempts != 1 || m.ConnectFailures != 1 {
			t.Errorf("EGRESS IPv6 attempts=%d failures=%d, want 1, 1", m.ConnectAttempts, m.ConnectFailures)
		}

		evs := f.readEvents(t, 300*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			return ev.SignalKind == abi.SignalConnectFailure && ev.RemotePort == port
		})
		if len(evs) != 1 {
			t.Fatalf("got %d IPv6 connect-failure events for port %d, want 1", len(evs), port)
		}
		if evs[0].ReasonCode != uint32(unix.ENETUNREACH) || evs[0].Family != afInet6 || evs[0].RemoteIP != mcast6 {
			t.Errorf("unexpected IPv6 event: %+v", evs[0])
		}
	})

	t.Run("V4MappedNotDoubleCounted", func(t *testing.T) {
		const port = 19403
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			t.Skipf("no AF_INET6 socket: %v", err)
		}
		defer unix.Close(fd)
		err = unix.Connect(fd, &unix.SockaddrInet6{Port: port, Addr: v4Mapped(mcast4)})
		if !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("connect([::ffff:224.0.0.1]:%d) = %v, want ENETUNREACH", port, err)
		}

		ek := abi.FlowKey{
			CgroupID:   cg,
			RemoteIP:   v4Mapped(mcast4),
			RemotePort: port,
			Protocol:   ipprotoTCP,
			Direction:  abi.DirectionEgress,
			Family:     afInet,
		}
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].ConnectFailures >= 1
		})
		m := flows[ek]
		if m.ConnectAttempts != 1 || m.ConnectFailures != 1 {
			t.Errorf("v4-mapped attempts=%d failures=%d, want 1, 1 (no double-count)", m.ConnectAttempts, m.ConnectFailures)
		}

		evs := f.readEvents(t, 300*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			return ev.SignalKind == abi.SignalConnectFailure && ev.RemotePort == port
		})
		if len(evs) != 1 {
			t.Fatalf("got %d events for v4-mapped sync connect failure, want 1", len(evs))
		}
		if evs[0].Family != afInet || evs[0].ReasonCode != uint32(unix.ENETUNREACH) {
			t.Errorf("unexpected v4-mapped event: %+v", evs[0])
		}
	})
}

// TestTCPSendmsgSnapshot verifies fexit/tcp_sendmsg is attached and advances
// TCP volume counters while the connection remains open (exercising sk_state).
func TestTCPSendmsgSnapshot(t *testing.T) {
	const sent = 32 << 10
	cg := selfCgroupID(t)
	f := loadSensors(t)
	f.requireTrampolines(t, "tcp_sendmsg")

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := ln.Addr().(*net.TCPAddr).Port

	acc := acceptOne(ln)
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := accepted(t, acc)
	defer server.Close()

	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(server, make([]byte, sent+1))
		done <- err
	}()
	if _, err := client.Write(make([]byte, sent)); err != nil {
		t.Fatal(err)
	}
	// Let the ACK for the 32 KiB write arrive and update tcp_sock.bytes_acked,
	// then issue a 1-byte write (with no reply from the server and without
	// closing) so fexit/tcp_sendmsg snapshots the full >= 32 KiB delta.
	time.Sleep(50 * time.Millisecond)
	if _, err := client.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	ek := egressKey(cg, p)
	flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
		return fl[ek].TxBytes >= sent && fl[ek].TxPackets > 0
	})
	if m := flows[ek]; m.TxBytes < sent || m.TxPackets == 0 {
		t.Errorf("EGRESS tx_bytes=%d tx_packets=%d, want >= %d and > 0", m.TxBytes, m.TxPackets, sent)
	}
}

// TestZeroWindowEdge verifies FR-2.2 edge-triggered ZERO_WINDOW_LOCAL and
// ZERO_WINDOW_REMOTE signals with actual ports (no FR-1.5 zeroing).
func TestZeroWindowEdge(t *testing.T) {
	cg := selfCgroupID(t)
	f := loadSensors(t)

	// Small receive buffer on listener (inherited by accepted child socket) so
	// stalling reads fills the window quickly.
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 4096)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := ln.Addr().(*net.TCPAddr).Port

	acc := acceptOne(ln)
	d := net.Dialer{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, 4096)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	client, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	clientPort := client.LocalAddr().(*net.TCPAddr).Port
	server := accepted(t, acc)
	defer server.Close()

	// Pump data from client while server does NOT read until writes stall on
	// a full receive window.
	chunk := make([]byte, 4096)
	stall := func() int {
		t.Helper()
		client.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
		total := 0
		for range 256 {
			n, err := client.Write(chunk)
			total += n
			if err != nil {
				break
			}
		}
		return total
	}
	readZeroWin := func() (localEvs, remoteEvs []abi.PrecursorEvent) {
		t.Helper()
		evs := f.readEvents(t, 1200*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			if ev.SignalKind != abi.SignalZeroWinLocal && ev.SignalKind != abi.SignalZeroWinRemote {
				return false
			}
			return int(ev.RemotePort) == p || int(ev.LocalPort) == p
		})
		for _, ev := range evs {
			switch ev.SignalKind {
			case abi.SignalZeroWinLocal:
				localEvs = append(localEvs, ev)
			case abi.SignalZeroWinRemote:
				remoteEvs = append(remoteEvs, ev)
			}
		}
		return localEvs, remoteEvs
	}

	written1 := stall()
	localEvs, remoteEvs := readZeroWin()

	if len(remoteEvs) != 1 {
		t.Errorf("phase 1: got %d SIGNAL_ZERO_WIN_REMOTE events, want exactly 1 (edge-triggered): %+v", len(remoteEvs), remoteEvs)
	} else {
		ev := remoteEvs[0]
		if ev.Direction != abi.DirectionEgress || ev.Protocol != ipprotoTCP || ev.Family != afInet ||
			ev.CgroupID != cg || int(ev.RemotePort) != p || int(ev.LocalPort) != clientPort {
			t.Errorf("phase 1: unexpected REMOTE zero-window event: %+v (want egress, cg=%d, rport=%d, lport=%d)",
				ev, cg, p, clientPort)
		}
	}

	if len(localEvs) != 1 {
		t.Errorf("phase 1: got %d SIGNAL_ZERO_WIN_LOCAL events, want exactly 1 (edge-triggered): %+v", len(localEvs), localEvs)
	} else {
		ev := localEvs[0]
		if ev.Direction != abi.DirectionIngress || ev.Protocol != ipprotoTCP || ev.Family != afInet ||
			ev.CgroupID != cg || int(ev.LocalPort) != p || int(ev.RemotePort) != clientPort {
			t.Errorf("phase 1: unexpected LOCAL zero-window event: %+v (want ingress, cg=%d, lport=%d, rport=%d)",
				ev, cg, p, clientPort)
		}
	}

	// Phase 2: drain receiver so the window reopens, exchange a small
	// round-trip so tcp_probe fires on both sides with wnd > 0 (re-arming
	// ZW_LOCAL_ACTIVE and ZW_REMOTE_ACTIVE), then stall a second time and
	// verify a second edge fires on each side.
	client.SetWriteDeadline(time.Time{})
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, written1)); err != nil {
		t.Fatalf("drain phase 1 payload (%d bytes): %v", written1, err)
	}
	ping := make([]byte, 64)
	if _, err := client.Write(ping); err != nil {
		t.Fatalf("re-arm client write: %v", err)
	}
	if _, err := io.ReadFull(server, make([]byte, len(ping))); err != nil {
		t.Fatalf("re-arm server read: %v", err)
	}
	if _, err := server.Write(ping); err != nil {
		t.Fatalf("re-arm server reply: %v", err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(client, make([]byte, len(ping))); err != nil {
		t.Fatalf("re-arm client read: %v", err)
	}

	_ = stall()
	localEvs2, remoteEvs2 := readZeroWin()
	if len(remoteEvs2) != 1 {
		t.Errorf("phase 2 (re-arm): got %d SIGNAL_ZERO_WIN_REMOTE events, want exactly 1: %+v", len(remoteEvs2), remoteEvs2)
	}
	if len(localEvs2) != 1 {
		t.Errorf("phase 2 (re-arm): got %d SIGNAL_ZERO_WIN_LOCAL events, want exactly 1: %+v", len(localEvs2), localEvs2)
	}
}

// TestListenOverflowAndRetransmit verifies:
//   - FR-2.2 LISTEN_QUEUE_OVERFLOW (reason_code = 1 ACCEPT_QUEUE_FULL, and
//     reason_code = 2 SYN_QUEUE_FULL on a zero-backlog listener), exercising
//     sk_ack_backlog, sk_max_ack_backlog and icsk_accept_qlen;
//   - FR-2.1 TCP retransmits (tp_btf/tcp_retransmit_skb) triggered by the
//     dropped SYN's 1-second retransmit.
func TestListenOverflowAndRetransmit(t *testing.T) {
	cg := selfCgroupID(t)
	f := loadSensors(t)
	f.requireTrampolines(t, "tcp_conn_req", "tcp_v4_syn_recv", "tcp_v6_syn_recv")

	// Raw listening socket with backlog=1 (sk_max_ack_backlog=1) and NO
	// accept() calls. Two connections fill sk_ack_backlog to 2 (> 1); the
	// third SYN overflows the accept queue, gets dropped silently, and
	// retransmits after TCP_TIMEOUT_INIT (~1s).
	lfd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(lfd)
	if err := unix.Bind(lfd, &unix.SockaddrInet4{Addr: loopback4}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(lfd, 1); err != nil {
		t.Fatal(err)
	}
	sa, err := unix.Getsockname(lfd)
	if err != nil {
		t.Fatal(err)
	}
	p := sa.(*unix.SockaddrInet4).Port

	// Fill the accept queue without calling accept().
	var fillers []net.Conn
	defer func() {
		for _, c := range fillers {
			c.Close()
		}
	}()
	for range 2 {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p), time.Second)
		if err != nil {
			t.Fatalf("filler dial: %v", err)
		}
		fillers = append(fillers, c)
	}

	// Non-blocking client whose SYN hits the full accept queue and triggers
	// both SIGNAL_LISTEN_OVERFLOW(1) and a SYN retransmit ~1s later.
	cfd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(cfd)
	if err := unix.Connect(cfd, &unix.SockaddrInet4{Port: p, Addr: loopback4}); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		t.Fatalf("overflow connect: %v", err)
	}

	evs := f.readEvents(t, 1600*time.Millisecond, func(ev abi.PrecursorEvent) bool {
		return ev.SignalKind == abi.SignalListenOverflow && int(ev.LocalPort) == p
	})
	var sawAcceptFull bool
	for _, ev := range evs {
		if ev.ReasonCode == abi.ListenOverflowAcceptQueue &&
			ev.Direction == abi.DirectionIngress &&
			ev.Protocol == ipprotoTCP &&
			ev.Family == afInet &&
			ev.CgroupID == cg {
			sawAcceptFull = true
		}
	}
	if !sawAcceptFull {
		t.Errorf("no ACCEPT_QUEUE_FULL (reason=1) listen-overflow event for port %d; got %+v", p, evs)
	}

	// Check that tcp_retransmit recorded at least 1 retransmit on the EGRESS
	// flow to port p.
	ek := egressKey(cg, p)
	flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
		return fl[ek].Retransmits >= 1
	})
	if flows[ek].Retransmits < 1 {
		t.Errorf("EGRESS retransmits = %d, want >= 1", flows[ek].Retransmits)
	}

	// Also test SYN_QUEUE_FULL (reason_code = 2) with backlog = 0
	// (sk_max_ack_backlog = 0, so qlen (0) >= 0 at tcp_conn_request).
	lfd0, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(lfd0)
	if err := unix.Bind(lfd0, &unix.SockaddrInet4{Addr: loopback4}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(lfd0, 0); err != nil {
		t.Fatal(err)
	}
	sa0, err := unix.Getsockname(lfd0)
	if err != nil {
		t.Fatal(err)
	}
	p0 := sa0.(*unix.SockaddrInet4).Port
	cfd0, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(cfd0)
	_ = unix.Connect(cfd0, &unix.SockaddrInet4{Port: p0, Addr: loopback4})

	evs0 := f.readEvents(t, 500*time.Millisecond, func(ev abi.PrecursorEvent) bool {
		return ev.SignalKind == abi.SignalListenOverflow && int(ev.LocalPort) == p0
	})
	var sawSynFull bool
	for _, ev := range evs0 {
		if ev.ReasonCode == abi.ListenOverflowSynQueue &&
			ev.Direction == abi.DirectionIngress &&
			ev.Protocol == ipprotoTCP &&
			ev.CgroupID == cg {
			sawSynFull = true
		}
	}
	if !sawSynFull {
		t.Errorf("no SYN_QUEUE_FULL (reason=2) listen-overflow event for port %d; got %+v", p0, evs0)
	}
}

// TestSkbDropSensor verifies FR-2.3: DROP_REASON_FILTER filters denylisted
// drops (incrementing skb_events_filtered) and forwards actionable drops with
// skb->sk attribution (cgroup_id=0 when sk==NULL, own cgroup when sk!=NULL).
func TestSkbDropSensor(t *testing.T) {
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatal(err)
	}
	reasons, supported, err := kernlayout.ResolveDropReasons(kspec, nil)
	if err != nil {
		t.Fatalf("ResolveDropReasons: %v", err)
	}
	if !supported {
		t.Skip("kernel kfree_skb tracepoint lacks reason argument (< 5.17)")
	}
	var noSocketCode uint32
	for code, name := range reasons {
		if name == "SKB_DROP_REASON_NO_SOCKET" {
			noSocketCode = code
		}
	}
	if noSocketCode == 0 {
		t.Fatal("SKB_DROP_REASON_NO_SOCKET not found in resolved drop reasons")
	}

	cg := selfCgroupID(t)

	t.Run("ActionableDrops", func(t *testing.T) {
		f := loadSensorsWith(t, nil, func(opts *bpfload.Options) {
			opts.DropReasons = kernlayout.DropReasonCodes(reasons)
		})
		if !f.objs.SkbDropReasonActive {
			t.Fatal("SkbDropReasonActive = false, want true")
		}

		// Trigger SKB_DROP_REASON_NO_SOCKET (skb->sk == NULL -> cgroup_id = 0)
		// by sending UDP datagrams to an unbound loopback port.
		closedPort := freeUDPPort(t)
		fd := rawUDP(t, unix.AF_INET)
		to := &unix.SockaddrInet4{Port: closedPort, Addr: loopback4}
		for range 5 {
			_ = unix.Sendto(fd, []byte("drop-me"), 0, to)
		}

		evs := f.readEvents(t, 400*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			return ev.SignalKind == abi.SignalSkbDrop
		})

		var sawNoSock bool
		for _, ev := range evs {
			if _, allowed := reasons[ev.ReasonCode]; !allowed {
				t.Errorf("received filtered/benign drop reason %d: %+v", ev.ReasonCode, ev)
			}
			if ev.ReasonCode == noSocketCode && int(ev.LocalPort) == closedPort && ev.Protocol == ipprotoUDP {
				if ev.CgroupID != 0 {
					t.Errorf("NO_SOCKET drop has cgroup_id %d, want 0", ev.CgroupID)
				}
				if ev.Family != afInet || ev.RemoteIP != v4Mapped(loopback4) {
					t.Errorf("NO_SOCKET drop unexpected tuple: %+v", ev)
				}
				sawNoSock = true
			}
		}
		if !sawNoSock {
			t.Errorf("did not observe SKB_DROP_REASON_NO_SOCKET (%d) for port %d", noSocketCode, closedPort)
		}
	})

	t.Run("SocketAttribution", func(t *testing.T) {
		// Use the default actionable drop reasons (excluding
		// DefaultDropReasonDenylist) so purging unread error skbs from a
		// closed UDP socket's sk_error_queue (where sock_queue_err_skb set
		// skb->sk = sk) verifies skb_sk attribution, skb_protocol filtering,
		// and tuple extraction under production filtering.
		f := loadSensorsWith(t, nil, func(opts *bpfload.Options) {
			opts.DropReasons = kernlayout.DropReasonCodes(reasons)
		})

		// Trigger skb_queue_purge on sk->sk_error_queue where sock_queue_err_skb
		// already called skb_set_owner_r(skb, sk): enable IP_RECVERR on a
		// connected UDP socket, send to a closed loopback port (queuing an
		// ICMP error skb on sk_error_queue with skb->sk == sk, where
		// fill_from_connected_sk supplies the UDP 4-tuple), then close unread.
		closedPort := freeUDPPort(t)
		sfd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.SetsockoptInt(sfd, unix.IPPROTO_IP, unix.IP_RECVERR, 1); err != nil {
			unix.Close(sfd)
			t.Fatal(err)
		}
		if err := unix.Connect(sfd, &unix.SockaddrInet4{Port: closedPort, Addr: loopback4}); err != nil {
			unix.Close(sfd)
			t.Fatal(err)
		}
		for range 3 {
			_ = unix.Send(sfd, []byte("recverr"), 0)
		}
		time.Sleep(20 * time.Millisecond)
		unix.Close(sfd)

		evs := f.readEvents(t, 400*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			return ev.SignalKind == abi.SignalSkbDrop && ev.CgroupID == cg
		})
		if len(evs) == 0 {
			t.Fatalf("did not observe actionable kfree_skb with skb->sk attributed to cgroup %d", cg)
		}
		var sawTuple bool
		for _, ev := range evs {
			if _, allowed := reasons[ev.ReasonCode]; !allowed {
				t.Errorf("received denylisted/benign drop reason %d: %+v", ev.ReasonCode, ev)
			}
			// During close(), udp_lib_unhash clears sk_num to 0 before
			// udp_destroy_sock purges sk_error_queue, so LocalPort is 0 here
			// while sk_daddr/sk_dport/sk_protocol remain intact.
			if ev.Protocol == ipprotoUDP && ev.Family == afInet &&
				ev.Direction == abi.DirectionEgress &&
				ev.RemoteIP == v4Mapped(loopback4) &&
				int(ev.RemotePort) == closedPort {
				sawTuple = true
			}
		}
		if !sawTuple {
			t.Errorf("attributed skb_drop events did not carry expected UDP/IPv4 tuple (remote=127.0.0.1:%d): %+v",
				closedPort, evs)
		}
	})

	t.Run("FilteredDropsIncrementCounter", func(t *testing.T) {
		// Exclude SKB_DROP_REASON_NO_SOCKET via a custom denylist so sending to
		// a closed UDP port must be filtered in-kernel and counted in
		// skb_events_filtered with zero matching ringbuf events.
		customDeny := append(append([]string{}, kernlayout.DefaultDropReasonDenylist...), "SKB_DROP_REASON_NO_SOCKET")
		filtered, ok, err := kernlayout.ResolveDropReasons(kspec, customDeny)
		if err != nil || !ok {
			t.Fatalf("ResolveDropReasons(customDeny): ok=%v err=%v", ok, err)
		}
		f := loadSensorsWith(t, nil, func(opts *bpfload.Options) {
			opts.DropReasons = kernlayout.DropReasonCodes(filtered)
		})

		closedPort := freeUDPPort(t)
		fd := rawUDP(t, unix.AF_INET)
		to := &unix.SockaddrInet4{Port: closedPort, Addr: loopback4}
		for range 5 {
			_ = unix.Sendto(fd, []byte("filter-me"), 0, to)
		}

		evs := f.readEvents(t, 300*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			return ev.SignalKind == abi.SignalSkbDrop && ev.ReasonCode == noSocketCode && int(ev.LocalPort) == closedPort
		})
		if len(evs) != 0 {
			t.Errorf("got %d filtered NO_SOCKET events on ringbuf, want 0: %+v", len(evs), evs)
		}
		counters, err := f.harvester.Counters()
		if err != nil {
			t.Fatalf("Counters: %v", err)
		}
		t.Logf("filtered skb_drop counters: %+v", counters)
		if counters.SkbEventsFiltered < 5 {
			t.Errorf("skb_events_filtered = %d, want >= 5", counters.SkbEventsFiltered)
		}
	})
}

// TestPrecursorRateLimiting verifies FR-2.5: the per-CPU token bucket bounds
// ring-buffer emission and increments precursor_ratelimited without dropping
// flow metrics.
func TestPrecursorRateLimiting(t *testing.T) {
	const (
		rate  = 1
		burst = 3
		tries = 25
		port  = 19450
	)
	cg := selfCgroupID(t)
	f := loadSensorsWith(t, func(cfg *abi.ReceptorConfig) {
		cfg.RatelimitRatePerSec = rate
		cfg.RatelimitBurst = burst
	}, nil)
	f.requireTrampolines(t, "tcp_v4_connect")

	// Pin this goroutine to one CPU so every connect() hits the same per-CPU
	// token bucket.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var origMask unix.CPUSet
	if err := unix.SchedGetaffinity(0, &origMask); err != nil {
		t.Fatalf("SchedGetaffinity: %v", err)
	}
	var single unix.CPUSet
	for cpu := range 1024 {
		if origMask.IsSet(cpu) {
			single.Set(cpu)
			break
		}
	}
	if single.Count() != 1 {
		t.Fatalf("no online CPU found in affinity mask")
	}
	if err := unix.SchedSetaffinity(0, &single); err != nil {
		t.Fatalf("SchedSetaffinity(single): %v", err)
	}
	defer func() {
		if err := unix.SchedSetaffinity(0, &origMask); err != nil {
			t.Errorf("restore SchedSetaffinity: %v", err)
		}
	}()

	mcast4 := [4]byte{224, 0, 0, 1}
	for range tries {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: mcast4})
		unix.Close(fd)
	}

	evs := f.readEvents(t, 300*time.Millisecond, func(ev abi.PrecursorEvent) bool {
		return ev.SignalKind == abi.SignalConnectFailure && ev.RemotePort == port
	})
	counters, err := f.harvester.Counters()
	if err != nil {
		t.Fatalf("Counters: %v", err)
	}
	t.Logf("ratelimit: emitted=%d ratelimited=%d", len(evs), counters.PrecursorRatelimited)
	if len(evs) == 0 || len(evs) > burst {
		t.Errorf("emitted %d events, want 1..=%d (burst=%d)", len(evs), burst, burst)
	}
	if counters.PrecursorRatelimited < uint64(tries-burst) {
		t.Errorf("precursor_ratelimited = %d, want >= %d", counters.PrecursorRatelimited, tries-burst)
	}

	// Flow metrics must still count every single failure even when precursors
	// were rate-limited.
	ek := abi.FlowKey{
		CgroupID:   cg,
		RemoteIP:   v4Mapped(mcast4),
		RemotePort: port,
		Protocol:   ipprotoTCP,
		Direction:  abi.DirectionEgress,
		Family:     afInet,
	}
	flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
		return fl[ek].ConnectFailures >= tries
	})
	if got := flows[ek].ConnectFailures; got != tries {
		t.Errorf("flow connect_failures = %d, want %d (unaffected by precursor rate limit)", got, tries)
	}
}

// TestDirectionRule2Userlocks verifies the SOCK_BINDPORT_LOCK (8) vs
// SOCK_BINDADDR_LOCK (4) distinction in sk_userlocks (FR-1.2 rule 2):
//   - a wildcard-bound server (0.0.0.0:<port> or [::]:<port>) sets ONLY
//     SOCK_BINDPORT_LOCK (8) and must classify as DIRECTION_INGRESS
//     (local_port = bound port, remote_port = 0), NOT EGRESS;
//   - a client explicitly binding source IP with an ephemeral port
//     (127.0.0.1:0) sets ONLY SOCK_BINDADDR_LOCK (4) and must classify as
//     DIRECTION_EGRESS (remote_port = server port, local_port = 0), NOT INGRESS.
func TestDirectionRule2Userlocks(t *testing.T) {
	const n = 64
	cg := selfCgroupID(t)
	lo4 := v4Mapped(loopback4)

	t.Run("WildcardBindIPv4IsIngress", func(t *testing.T) {
		f := loadSensors(t)
		f.requireUDP(t)

		q := freeUDPPort(t)
		server, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		served := echoOnce(t, server)

		client, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		clientPort := client.LocalAddr().(*net.UDPAddr).Port
		if _, err := client.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Read(make([]byte, n)); err != nil {
			t.Fatalf("client read reply: %v", err)
		}
		waitDone(t, served)

		ek, ik := udpEgressKey(cg, lo4, afInet, q), udpIngressKey(cg, lo4, afInet, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ik].RxPackets >= 1 && fl[ik].TxPackets >= 1 &&
				fl[ek].TxPackets >= 1 && fl[ek].RxPackets >= 1
		})

		i := requireOnlyUDPKey(t, flows, "wildcard server INGRESS", ik, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && (int(k.LocalPort) == q || int(k.LocalPort) == clientPort)
		})
		wantCounts(t, "wildcard server INGRESS", i, 1, n, 1, n)

		// Server must NOT be misclassified as EGRESS to clientPort.
		if wrong := udpKeysWhere(flows, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && int(k.RemotePort) == clientPort
		}); len(wrong) != 0 {
			t.Errorf("wildcard server misclassified as EGRESS: %+v", wrong)
		}
	})

	t.Run("WildcardBindIPv6IsIngress", func(t *testing.T) {
		f := loadSensors(t)
		f.requireUDP(t)

		q := freeUDP6Port(t)
		server, err := net.ListenPacket("udp6", fmt.Sprintf("[::]:%d", q))
		if err != nil {
			t.Skipf("no IPv6 wildcard UDP listener: %v", err)
		}
		defer server.Close()
		served := echoOnce(t, server)

		client, err := net.Dial("udp6", fmt.Sprintf("[::1]:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		clientPort := client.LocalAddr().(*net.UDPAddr).Port
		if _, err := client.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Read(make([]byte, n)); err != nil {
			t.Fatalf("client read reply: %v", err)
		}
		waitDone(t, served)

		ek, ik := udpEgressKey(cg, loopback6, afInet6, q), udpIngressKey(cg, loopback6, afInet6, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ik].RxPackets >= 1 && fl[ik].TxPackets >= 1 &&
				fl[ek].TxPackets >= 1 && fl[ek].RxPackets >= 1
		})

		i := requireOnlyUDPKey(t, flows, "wildcard IPv6 server INGRESS", ik, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && (int(k.LocalPort) == q || int(k.LocalPort) == clientPort)
		})
		wantCounts(t, "wildcard IPv6 server INGRESS", i, 1, n, 1, n)

		if wrong := udpKeysWhere(flows, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && int(k.RemotePort) == clientPort
		}); len(wrong) != 0 {
			t.Errorf("wildcard IPv6 server misclassified as EGRESS: %+v", wrong)
		}
	})

	t.Run("IPOnlyBindClientIsEgress", func(t *testing.T) {
		f := loadSensors(t)
		f.requireUDP(t)

		q := freeUDPPort(t)
		server, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		served := echoOnce(t, server)

		// Binding 127.0.0.1:0 sets SOCK_BINDADDR_LOCK (4) ONLY, NOT
		// SOCK_BINDPORT_LOCK (8).
		client, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		clientPort := client.LocalAddr().(*net.UDPAddr).Port

		if _, err := client.WriteTo(make([]byte, n), &net.UDPAddr{IP: net.IP(loopback4[:]), Port: q}); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := client.ReadFrom(make([]byte, n)); err != nil {
			t.Fatalf("client read reply: %v", err)
		}
		waitDone(t, served)

		ek, ik := udpEgressKey(cg, lo4, afInet, q), udpIngressKey(cg, lo4, afInet, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].TxPackets >= 1 && fl[ek].RxPackets >= 1 &&
				fl[ik].RxPackets >= 1 && fl[ik].TxPackets >= 1
		})

		e := requireOnlyUDPKey(t, flows, "IP-only bound client EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && (int(k.RemotePort) == q || int(k.RemotePort) == clientPort)
		})
		wantCounts(t, "IP-only bound client EGRESS", e, 1, n, 1, n)

		// Client must NOT be misclassified as INGRESS on its ephemeral port.
		if wrong := udpKeysWhere(flows, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && int(k.LocalPort) == clientPort
		}); len(wrong) != 0 {
			t.Errorf("IP-only bound client misclassified as INGRESS: %+v", wrong)
		}
	})
}
