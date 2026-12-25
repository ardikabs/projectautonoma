//go:build privileged

package sensors

import (
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

const (
	ipprotoTCP   = 6
	afInet       = 2
	afInet6      = 10
	econnrefused = 111
)

// egressKey is the EGRESS flow key of a connection from this process to
// 127.0.0.1:port (FR-1.5: local_port 0).
func egressKey(cg uint64, port int) abi.FlowKey {
	return abi.FlowKey{
		CgroupID:   cg,
		RemoteIP:   v4Mapped(loopback4),
		RemotePort: uint16(port),
		Protocol:   ipprotoTCP,
		Direction:  abi.DirectionEgress,
		Family:     afInet,
	}
}

// ingressKey is the INGRESS flow key of connections from 127.0.0.1 accepted
// by this process on port (FR-1.5: remote_port 0).
func ingressKey(cg uint64, port int) abi.FlowKey {
	return abi.FlowKey{
		CgroupID:  cg,
		RemoteIP:  v4Mapped(loopback4),
		LocalPort: uint16(port),
		Protocol:  ipprotoTCP,
		Direction: abi.DirectionIngress,
		Family:    afInet,
	}
}

// keysWhere returns the TCP keys of flows that satisfy match.
func keysWhere(flows map[abi.FlowKey]abi.FlowMetrics, match func(abi.FlowKey) bool) []abi.FlowKey {
	var keys []abi.FlowKey
	for k := range flows {
		if k.Protocol == ipprotoTCP && match(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// requireOnlyKey fails unless want is the one key in flows that match
// selects, and returns its metrics.
func requireOnlyKey(t *testing.T, flows map[abi.FlowKey]abi.FlowMetrics, what string, want abi.FlowKey, match func(abi.FlowKey) bool) abi.FlowMetrics {
	t.Helper()
	keys := keysWhere(flows, match)
	if len(keys) != 1 || keys[0] != want {
		t.Fatalf("%s keys %+v, want exactly %+v", what, keys, want)
	}
	return flows[want]
}

// writeAll writes n zero bytes to c in the background.
func writeAll(c net.Conn, n int) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := c.Write(make([]byte, n))
		done <- err
	}()
	return done
}

// exchange sends n bytes on c and reads n bytes back from an echo peer.
func exchange(t *testing.T, c net.Conn, n int) {
	t.Helper()
	wrote := writeAll(c, n)
	if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
		t.Fatalf("read %d echoed bytes: %v", n, err)
	}
	if err := <-wrote; err != nil {
		t.Fatalf("write %d bytes: %v", n, err)
	}
}

// echo copies everything c receives back to it, then closes c once the peer
// has closed. The returned channel is closed when c is.
func echo(c net.Conn) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(c, c)
		c.Close()
	}()
	return done
}

func waitClosed(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server side did not close")
	}
}

func TestTCPSensors(t *testing.T) {
	cg := selfCgroupID(t)
	t.Logf("own cgroup id %d", cg)

	t.Run("EgressAndIngress", func(t *testing.T) {
		const sent, replied = 64 << 10, 16 << 10
		f := loadSensors(t)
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
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			defer server.Close()
			if _, err := io.ReadFull(server, make([]byte, sent)); err != nil {
				t.Errorf("server read: %v", err)
				return
			}
			if _, err := server.Write(make([]byte, replied)); err != nil {
				t.Errorf("server write: %v", err)
				return
			}
			io.Copy(io.Discard, server) // until the client closes
		}()

		if _, err := client.Write(make([]byte, sent)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, make([]byte, replied)); err != nil {
			t.Fatal(err)
		}
		client.Close()
		waitClosed(t, serverDone)

		ek, ik := egressKey(cg, p), ingressKey(cg, p)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			e, i := fl[ek], fl[ik]
			return e.ActiveCloses >= 1 && e.TxBytes >= sent && e.RxBytes >= replied &&
				i.RxBytes >= sent && i.TxBytes >= replied
		})

		e := requireOnlyKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && int(k.RemotePort) == p
		})
		if e.ConnectAttempts != 1 || e.ConnectSuccesses != 1 {
			t.Errorf("EGRESS connect_attempts %d connect_successes %d, want 1 and 1", e.ConnectAttempts, e.ConnectSuccesses)
		}
		if e.ConnectFailures != 0 {
			t.Errorf("EGRESS connect_failures %d, want 0", e.ConnectFailures)
		}
		if e.TxBytes < sent || e.RxBytes < replied {
			t.Errorf("EGRESS tx_bytes %d rx_bytes %d, want >= %d and >= %d", e.TxBytes, e.RxBytes, sent, replied)
		}
		if e.TxPackets == 0 || e.RxPackets == 0 {
			t.Errorf("EGRESS tx_packets %d rx_packets %d, want > 0", e.TxPackets, e.RxPackets)
		}
		if e.SrttSamples == 0 || e.SrttMinUs < 1 || e.SrttMaxUs < e.SrttMinUs || e.SrttSumUs < uint64(e.SrttSamples)*uint64(e.SrttMinUs) {
			t.Errorf("EGRESS srtt samples %d min %d max %d sum %d: want samples > 0, 1 <= min <= max, sum >= samples*min",
				e.SrttSamples, e.SrttMinUs, e.SrttMaxUs, e.SrttSumUs)
		}
		if e.ActiveCloses < 1 {
			t.Errorf("EGRESS active_closes %d, want >= 1", e.ActiveCloses)
		}

		i := requireOnlyKey(t, flows, "INGRESS", ik, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && int(k.LocalPort) == p
		})
		if i.RxBytes < sent || i.TxBytes < replied {
			t.Errorf("INGRESS rx_bytes %d tx_bytes %d, want >= %d and >= %d", i.RxBytes, i.TxBytes, sent, replied)
		}
		if i.ConnectAttempts != 0 || i.ActiveCloses != 0 {
			t.Errorf("INGRESS connect_attempts %d active_closes %d, want 0 and 0 (passive side)", i.ConnectAttempts, i.ActiveCloses)
		}
	})

	t.Run("ConnectRefused", func(t *testing.T) {
		f := loadSensors(t)
		q := freePort(t)
		_, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", q))
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("dial closed port %d: %v, want ECONNREFUSED", q, err)
		}

		ek := egressKey(cg, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].ConnectFailures >= 1
		})
		e := requireOnlyKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && int(k.RemotePort) == q
		})
		if e.ConnectFailures != 1 || e.ConnectAttempts != 1 || e.ConnectSuccesses != 0 {
			t.Errorf("EGRESS connect_failures %d attempts %d successes %d, want 1, 1, 0",
				e.ConnectFailures, e.ConnectAttempts, e.ConnectSuccesses)
		}

		evs := f.readEvents(t, 500*time.Millisecond, func(ev abi.PrecursorEvent) bool {
			return ev.SignalKind == abi.SignalConnectFailure && int(ev.RemotePort) == q
		})
		if len(evs) != 1 {
			t.Fatalf("%d connect-failure events for port %d, want 1", len(evs), q)
		}
		ev := evs[0]
		if ev.ReasonCode != econnrefused {
			t.Errorf("event reason_code %d, want %d (ECONNREFUSED)", ev.ReasonCode, econnrefused)
		}
		if ev.Direction != abi.DirectionEgress || ev.Protocol != ipprotoTCP || ev.Family != afInet {
			t.Errorf("event direction %d protocol %d family %d, want %d, %d, %d",
				ev.Direction, ev.Protocol, ev.Family, abi.DirectionEgress, ipprotoTCP, afInet)
		}
		if ev.CgroupID != cg || ev.RemoteIP != v4Mapped(loopback4) {
			t.Errorf("event cgroup_id %d remote_ip %v, want %d and ::ffff:127.0.0.1", ev.CgroupID, ev.RemoteIP, cg)
		}
		// local_port is not checked: for an unbound client the kernel has
		// released the port (sk_num = 0) before the CLOSE transition fires.
		if ev.KtimeNs == 0 {
			t.Error("event ktime_ns 0")
		}
	})

	t.Run("DualStackListener", func(t *testing.T) {
		const n = 4 << 10
		f := loadSensors(t)
		ln, err := net.Listen("tcp", "[::]:0")
		if err != nil {
			t.Skipf("no IPv6 wildcard listener: %v", err)
		}
		defer ln.Close()
		p := ln.Addr().(*net.TCPAddr).Port
		raw, err := ln.(*net.TCPListener).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		// The IPv4 client below connecting at all shows the socket is
		// dual-stack; check it really is AF_INET6.
		raw.Control(func(fd uintptr) {
			domain, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
			if err != nil || domain != unix.AF_INET6 {
				t.Fatalf("listener domain %d (%v), want AF_INET6", domain, err)
			}
		})

		acc := acceptOne(ln)
		client, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		serverDone := echo(accepted(t, acc))
		exchange(t, client, n)
		client.Close()
		waitClosed(t, serverDone)

		ik := ingressKey(cg, p)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ik].RxBytes >= n && fl[ik].TxBytes >= n
		})
		i := requireOnlyKey(t, flows, "INGRESS", ik, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && int(k.LocalPort) == p
		})
		if i.RxBytes < n || i.TxBytes < n {
			t.Errorf("INGRESS rx_bytes %d tx_bytes %d, want >= %d", i.RxBytes, i.TxBytes, n)
		}
		if keys := keysWhere(flows, func(k abi.FlowKey) bool { return k.Family == afInet6 && int(k.LocalPort) == p }); len(keys) != 0 {
			t.Errorf("AF_INET6 keys %+v for a v4-mapped peer, want none", keys)
		}
	})

	t.Run("PreexistingConnection", func(t *testing.T) {
		const history, more = 1 << 20, 4 << 10
		// An explicit port sets SOCK_BINDPORT_LOCK on the listener, which
		// accepted sockets inherit.
		p := freePort(t)
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		acc := acceptOne(ln)
		client, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		clientPort := client.LocalAddr().(*net.TCPAddr).Port
		serverDone := echo(accepted(t, acc))
		exchange(t, client, history)
		time.Sleep(100 * time.Millisecond) // let the last ACKs land

		f := loadSensors(t)
		for range more / 1024 {
			exchange(t, client, 1024)
		}
		client.Close()
		waitClosed(t, serverDone)

		ek, ik := egressKey(cg, p), ingressKey(cg, p)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].ActiveCloses >= 1 && fl[ek].TxBytes >= more && fl[ik].RxBytes >= more
		})

		// The client is unbound: rule 2 makes it EGRESS.
		e := requireOnlyKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && (int(k.RemotePort) == p || int(k.RemotePort) == clientPort)
		})
		if e.TxBytes < more || e.TxBytes >= history || e.RxBytes >= history {
			t.Errorf("EGRESS tx_bytes %d rx_bytes %d: want >= %d sent after load and < %d (no back-counting)",
				e.TxBytes, e.RxBytes, more, history)
		}
		if e.ConnectAttempts != 0 || e.ConnectSuccesses != 0 {
			t.Errorf("EGRESS connect_attempts %d successes %d, want 0: the handshake predates the load", e.ConnectAttempts, e.ConnectSuccesses)
		}
		if e.ActiveCloses != 1 {
			t.Errorf("EGRESS active_closes %d, want 1", e.ActiveCloses)
		}

		// The accepted socket inherited SOCK_BINDPORT_LOCK: rule 2 makes it
		// INGRESS on the service port.
		i := requireOnlyKey(t, flows, "INGRESS", ik, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && (int(k.LocalPort) == p || int(k.LocalPort) == clientPort)
		})
		if i.RxBytes < more || i.RxBytes >= history || i.TxBytes >= history {
			t.Errorf("INGRESS rx_bytes %d tx_bytes %d: want >= %d and < %d", i.RxBytes, i.TxBytes, more, history)
		}
	})
}
