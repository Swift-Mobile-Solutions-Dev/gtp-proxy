//go:build linux

package gtpu

import (
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// Per-packet DSCP marking uses IP_TOS (IPv4, also for v4-mapped destinations
// on a dual-stack socket) and IPV6_TCLASS control messages. The messages are
// prebuilt per TOS value so marking allocates nothing on the hot path.
var oobV4, oobV6 [256][]byte

func init() {
	for t := 0; t < 256; t++ {
		oobV4[t] = cmsg(syscall.IPPROTO_IP, syscall.IP_TOS, []byte{byte(t)})
		v := int32(t)
		oobV6[t] = cmsg(syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, (*[4]byte)(unsafe.Pointer(&v))[:])
	}
}

func cmsg(level, typ int, data []byte) []byte {
	b := make([]byte, syscall.CmsgSpace(len(data)))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = int32(level), int32(typ)
	h.SetLen(syscall.CmsgLen(len(data)))
	copy(b[syscall.CmsgLen(0):], data)
	return b
}

// writeTOS sends b to dst with the given TOS / Traffic Class byte.
func writeTOS(c *net.UDPConn, b []byte, dst netip.AddrPort, tos uint8) error {
	oob := oobV6[tos]
	if dst.Addr().Unmap().Is4() {
		oob = oobV4[tos]
	}
	_, _, err := c.WriteMsgUDPAddrPort(b, oob, dst)
	return err
}

const dscpSupported = true
