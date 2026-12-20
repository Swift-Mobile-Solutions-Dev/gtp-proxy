//go:build !linux

package gtpu

import (
	"net"
	"net/netip"
)

// writeTOS falls back to an unmarked send: per-packet DSCP needs the Linux
// IP_TOS / IPV6_TCLASS control messages.
func writeTOS(c *net.UDPConn, b []byte, dst netip.AddrPort, _ uint8) error {
	_, err := c.WriteToUDPAddrPort(b, dst)
	return err
}

const dscpSupported = false
