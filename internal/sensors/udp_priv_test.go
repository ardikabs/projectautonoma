//go:build privileged

package sensors

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

const ipprotoUDP = 17

var loopback6 = [16]byte{15: 1}

// udpEgressKey is the EGRESS key of datagrams between this process and
// remote:port (FR-1.5: local_port 0).
func udpEgressKey(cg uint64, remote [16]byte, family uint8, port int) abi.FlowKey {
	return abi.FlowKey{
		CgroupID:   cg,
		RemoteIP:   remote,
		RemotePort: uint16(port),
		Protocol:   ipprotoUDP,
		Direction:  abi.DirectionEgress,
		Family:     family,
	}
}

// udpIngressKey is the INGRESS key of datagrams from remote received by this
// process on port (FR-1.5: remote_port 0).
func udpIngressKey(cg uint64, remote [16]byte, family uint8, port int) abi.FlowKey {
	return abi.FlowKey{
		CgroupID:  cg,
		RemoteIP:  remote,
		LocalPort: uint16(port),
		Protocol:  ipprotoUDP,
		Direction: abi.DirectionIngress,
		Family:    family,
	}
}

// udpKeysWhere returns the UDP keys of flows that satisfy match.
func udpKeysWhere(flows map[abi.FlowKey]abi.FlowMetrics, match func(abi.FlowKey) bool) []abi.FlowKey {
	var keys []abi.FlowKey
	for k := range flows {
		if k.Protocol == ipprotoUDP && match(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// requireOnlyUDPKey fails unless want is the one UDP key in flows that match
// selects, and returns its metrics.
func requireOnlyUDPKey(t *testing.T, flows map[abi.FlowKey]abi.FlowMetrics, what string, want abi.FlowKey, match func(abi.FlowKey) bool) abi.FlowMetrics {
	t.Helper()
	keys := udpKeysWhere(flows, match)
	if len(keys) != 1 || keys[0] != want {
		t.Fatalf("%s keys %+v, want exactly %+v", what, keys, want)
	}
	return flows[want]
}

// wantCounts checks the volume counters of one flow.
func wantCounts(t *testing.T, what string, m abi.FlowMetrics, txPackets, txBytes, rxPackets, rxBytes uint64) {
	t.Helper()
	if m.TxPackets != txPackets || m.TxBytes != txBytes || m.RxPackets != rxPackets || m.RxBytes != rxBytes {
		t.Errorf("%s tx_packets %d tx_bytes %d rx_packets %d rx_bytes %d, want %d, %d, %d, %d",
			what, m.TxPackets, m.TxBytes, m.RxPackets, m.RxBytes, txPackets, txBytes, rxPackets, rxBytes)
	}
	if m.SrttSamples != 0 || m.ConnectAttempts != 0 || m.ActiveCloses != 0 {
		t.Errorf("%s srtt_samples %d connect_attempts %d active_closes %d, want 0 for UDP",
			what, m.SrttSamples, m.ConnectAttempts, m.ActiveCloses)
	}
}

// freeUDPPort returns a UDP port on 127.0.0.1 that nothing is bound to.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return port
}

// freeUDP6Port is freeUDPPort on ::1; it skips the test where the host has
// no IPv6 loopback.
func freeUDP6Port(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return port
}

// rawUDP returns an unbound UDP socket of the given domain. Cleanup closes
// it.
func rawUDP(t *testing.T, domain int) int {
	t.Helper()
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	// Recvfrom below must not hang the test if a datagram is lost.
	tv := unix.NsecToTimeval((5 * time.Second).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	return fd
}

// echoOnce answers the first datagram c receives with the same bytes, from
// c, to its sender. The returned channel is closed when it has. Cleanup
// closes c and waits for the goroutine, so it never reports to t after the
// test is over; an error caused by that close is not a failure.
func echoOnce(t *testing.T, c net.PacketConn) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("server read: %v", err)
			}
			return
		}
		if _, err := c.WriteTo(buf[:n], from); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("server reply: %v", err)
		}
	}()
	t.Cleanup(func() {
		c.Close()
		<-done
	})
	return done
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not answer")
	}
}

func TestUDPSensors(t *testing.T) {
	cg := selfCgroupID(t)
	t.Logf("own cgroup id %d", cg)
	lo4 := v4Mapped(loopback4)

	t.Run("UnconnectedSendto", func(t *testing.T) {
		const n, count = 100, 3
		f := loadSensors(t)
		f.requireUDP(t)
		q := freeUDPPort(t)
		fd := rawUDP(t, unix.AF_INET)
		to := &unix.SockaddrInet4{Port: q, Addr: loopback4}
		for range count {
			if err := unix.Sendto(fd, make([]byte, n), 0, to); err != nil {
				t.Fatalf("sendto 127.0.0.1:%d: %v", q, err)
			}
		}

		ek := udpEgressKey(cg, lo4, afInet, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].TxPackets >= count
		})
		e := requireOnlyUDPKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return int(k.RemotePort) == q
		})
		wantCounts(t, "EGRESS", e, count, count*n, 0, 0)
	})

	t.Run("ServerReplyCountsOnEgress", func(t *testing.T) {
		const n = 100
		f := loadSensors(t)
		f.requireUDP(t)
		// An explicit port: only a non-zero bind port sets
		// SOCK_BINDPORT_LOCK.
		q := freeUDPPort(t)
		server, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		served := echoOnce(t, server)

		// A connected client: it sends with no address (the sk peer path).
		client, err := net.Dial("udp4", server.LocalAddr().String())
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
			e, i := fl[ek], fl[ik]
			return e.TxPackets >= 1 && e.RxPackets >= 1 && i.RxPackets >= 1 && i.TxPackets >= 1
		})
		e := requireOnlyUDPKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && (int(k.RemotePort) == q || int(k.RemotePort) == clientPort)
		})
		wantCounts(t, "client EGRESS", e, 1, n, 1, n)
		i := requireOnlyUDPKey(t, flows, "INGRESS", ik, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && (int(k.LocalPort) == q || int(k.LocalPort) == clientPort)
		})
		wantCounts(t, "server INGRESS", i, 1, n, 1, n)
	})

	t.Run("IPv6Sendto", func(t *testing.T) {
		const n = 100
		f := loadSensors(t)
		f.requireUDP(t)
		q := freeUDP6Port(t)
		server, err := net.ListenPacket("udp6", fmt.Sprintf("[::1]:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		served := echoOnce(t, server)

		fd := rawUDP(t, unix.AF_INET6)
		if err := unix.Sendto(fd, make([]byte, n), 0, &unix.SockaddrInet6{Port: q, Addr: loopback6}); err != nil {
			t.Fatalf("sendto [::1]:%d: %v", q, err)
		}
		if _, _, err := unix.Recvfrom(fd, make([]byte, n), 0); err != nil {
			t.Fatalf("recvfrom reply: %v", err)
		}
		waitDone(t, served)

		ek, ik := udpEgressKey(cg, loopback6, afInet6, q), udpIngressKey(cg, loopback6, afInet6, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			e, i := fl[ek], fl[ik]
			return e.TxPackets >= 1 && e.RxPackets >= 1 && i.RxPackets >= 1 && i.TxPackets >= 1
		})
		e := requireOnlyUDPKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && int(k.RemotePort) == q
		})
		wantCounts(t, "client EGRESS", e, 1, n, 1, n)
		i := requireOnlyUDPKey(t, flows, "INGRESS", ik, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionIngress && int(k.LocalPort) == q
		})
		wantCounts(t, "server INGRESS", i, 1, n, 1, n)
	})

	t.Run("IPv6Connected", func(t *testing.T) {
		const n = 100
		f := loadSensors(t)
		f.requireUDP(t)
		q := freeUDP6Port(t)
		server, err := net.ListenPacket("udp6", fmt.Sprintf("[::1]:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		served := echoOnce(t, server)

		// A connected AF_INET6 client: its peer comes from sk_v6_daddr.
		client, err := net.Dial("udp6", server.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if _, err := client.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Read(make([]byte, n)); err != nil {
			t.Fatalf("client read reply: %v", err)
		}
		waitDone(t, served)

		ek := udpEgressKey(cg, loopback6, afInet6, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].TxPackets >= 1 && fl[ek].RxPackets >= 1
		})
		e := requireOnlyUDPKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && int(k.RemotePort) == q
		})
		wantCounts(t, "client EGRESS", e, 1, n, 1, n)
	})

	t.Run("V4MappedNotDoubleCounted", func(t *testing.T) {
		const n = 100
		f := loadSensors(t)
		f.requireUDP(t)
		q := freeUDPPort(t)
		server, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", q))
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		served := echoOnce(t, server)

		// udpv6_sendmsg hands a v4-mapped destination to udp_sendmsg; only
		// the latter may count it. The reply is an IPv4 datagram received on
		// the AF_INET6 socket, normalised like the TCP dual-stack case.
		fd := rawUDP(t, unix.AF_INET6)
		if err := unix.Sendto(fd, make([]byte, n), 0, &unix.SockaddrInet6{Port: q, Addr: lo4}); err != nil {
			t.Fatalf("sendto [::ffff:127.0.0.1]:%d: %v", q, err)
		}
		if _, _, err := unix.Recvfrom(fd, make([]byte, n), 0); err != nil {
			t.Fatalf("recvfrom reply: %v", err)
		}
		waitDone(t, served)

		ek := udpEgressKey(cg, lo4, afInet, q)
		flows := f.collect(t, func(fl map[abi.FlowKey]abi.FlowMetrics) bool {
			return fl[ek].TxPackets >= 1 && fl[ek].RxPackets >= 1
		})
		e := requireOnlyUDPKey(t, flows, "EGRESS", ek, func(k abi.FlowKey) bool {
			return k.Direction == abi.DirectionEgress && int(k.RemotePort) == q
		})
		wantCounts(t, "EGRESS", e, 1, n, 1, n)
	})
}
