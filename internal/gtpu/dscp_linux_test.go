//go:build linux

package gtpu

import (
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

// recvTOS reads one datagram and returns the TOS byte it arrived with.
func recvTOS(t *testing.T, c *net.UDPConn) (payload []byte, tos int) {
	t.Helper()
	buf, oob := make([]byte, 2048), make([]byte, 128)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, oobn, _, _, err := c.ReadMsgUDP(buf, oob)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	tos = -1
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_TOS {
			tos = int(m.Data[0])
		}
	}
	return buf[:n], tos
}

func TestPreserveDSCP(t *testing.T) {
	peer, sender := listen(t), listen(t)
	raw, err := peer.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) {
		if err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_RECVTOS, 1); err != nil {
			t.Fatal(err)
		}
	})
	r, conn := startRelay(t, peer, Options{Policy: &Policy{PreserveDSCP: true}})
	r.Upsert(session.Forward{LocalTEID: 1, Src: addrA, Dst: session.Endpoint{Addr: addrA, TEID: 2}})

	sender.WriteTo(gpdu(1, ipv4(100, false, 0xb8, 17)), conn.LocalAddr()) // EF
	if _, tos := recvTOS(t, peer); tos != 0xb8 {
		t.Fatalf("outer TOS = %#x, want 0xb8 (EF preserved)", tos)
	}
	sender.WriteTo(gpdu(1, ipv4(100, false, 0x28, 17)), conn.LocalAddr()) // AF11
	if _, tos := recvTOS(t, peer); tos != 0x28 {
		t.Fatalf("outer TOS = %#x, want 0x28", tos)
	}
	// Disabled: packets leave unmarked.
	r.SetPolicy(Policy{})
	sender.WriteTo(gpdu(1, ipv4(100, false, 0xb8, 17)), conn.LocalAddr())
	if _, tos := recvTOS(t, peer); tos != 0 {
		t.Fatalf("TOS = %#x with preserve_dscp off", tos)
	}
}
