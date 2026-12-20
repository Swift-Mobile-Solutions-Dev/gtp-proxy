package gtpc

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
)

// sock is one bound GTPv2-C socket and the address families it can reach.
type sock struct {
	conn         *net.UDPConn
	v4, v6       bool
	specificAddr netip.Addr // bound address, invalid for a wildcard bind
}

func newSock(c *net.UDPConn) sock {
	s := sock{conn: c, v4: true, v6: true}
	if ap, ok := c.LocalAddr().(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(ap.IP); ok && !a.IsUnspecified() {
			a = a.Unmap()
			s.specificAddr = a
			s.v4, s.v6 = a.Is4(), a.Is6()
		}
	}
	return s
}

func (s sock) serves(a netip.Addr) bool {
	if a.Unmap().Is4() {
		return s.v4
	}
	return s.v6
}

// connFor picks the socket used to reach a: the socket the request being
// handled arrived on when it serves a's family, else the first one that does.
func (e *Engine) connFor(a netip.Addr) *net.UDPConn {
	if len(e.socks) == 1 {
		return e.socks[0].conn
	}
	if c := e.replyConn.Load(); c != nil {
		for _, s := range e.socks {
			if s.conn == c && s.serves(a) {
				return c
			}
		}
	}
	for _, s := range e.socks {
		if s.serves(a) {
			return s.conn
		}
	}
	return e.socks[0].conn
}

// boundFor returns a specific bound address that can face a peer at toward,
// preferring a matching family; ok is false for wildcard-only binds.
func (e *Engine) boundFor(toward netip.Addr) (netip.Addr, bool) {
	var fallback netip.Addr
	for _, s := range e.socks {
		if !s.specificAddr.IsValid() {
			continue
		}
		if !toward.IsValid() || s.serves(toward) {
			return s.specificAddr, true
		}
		if !fallback.IsValid() {
			fallback = s.specificAddr
		}
	}
	return fallback, fallback.IsValid()
}

// readLoop serves one socket until it is closed.
func (e *Engine) readLoop(ctx context.Context, s sock) {
	buf := make([]byte, 65535)
	multi := len(e.socks) > 1
	for {
		n, src, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			e.log.Warn("gtp-c read failed", "error", err)
			continue
		}
		if !multi {
			e.handle(buf[:n], normalize(src), time.Now())
			continue
		}
		// Sockets are read concurrently but messages are handled one at a
		// time, as with a single socket.
		e.hmu.Lock()
		e.replyConn.Store(s.conn)
		e.handle(buf[:n], normalize(src), time.Now())
		e.replyConn.Store(nil)
		e.hmu.Unlock()
	}
}

// advertiseU returns the address written into user-plane F-TEIDs facing a
// peer at toward: listeners.gtp-u-advertise (or its -v6 counterpart), else a
// specific gtp-u bind address of that family, else the C-plane advertise
// address.
func (e *Engine) advertiseU(c *config.CompiledConfig, toward netip.Addr) (netip.Addr, bool) {
	l := c.Config.Listeners
	if a, ok := l.AdvertiseU(toward); ok {
		return a, true
	}
	var fallback netip.Addr
	for _, b := range l.GTPUBinds() {
		host, _, err := net.SplitHostPort(b)
		if err != nil {
			continue
		}
		a, err := netip.ParseAddr(host)
		if err != nil || a.IsUnspecified() {
			continue
		}
		a = a.Unmap()
		if !toward.IsValid() || a.Is4() == toward.Unmap().Is4() {
			return a, true
		}
		if !fallback.IsValid() {
			fallback = a
		}
	}
	if a, ok := e.advertise(c, toward); ok {
		return a, true
	}
	return fallback, fallback.IsValid()
}

// advertise returns the address written into rewritten C-plane F-TEIDs facing
// a peer at toward.
func (e *Engine) advertise(c *config.CompiledConfig, toward netip.Addr) (netip.Addr, bool) {
	if a, ok := c.Config.Listeners.AdvertiseC(toward); ok {
		return a, true
	}
	return e.boundFor(toward)
}
