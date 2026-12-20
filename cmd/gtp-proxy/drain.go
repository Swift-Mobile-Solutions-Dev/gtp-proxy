package main

import (
	"context"
	"log/slog"
	"net"
	"time"
)

// drainTarget is the part of the GTP-C engine the drain needs.
type drainTarget interface {
	SetDraining(bool)
	Sessions() int
}

// drainPoll is how often the session count is checked while draining.
const drainPoll = 100 * time.Millisecond

// drain implements the graceful SIGTERM shutdown: /readyz turns unready, the
// engine refuses new Create Session Requests (existing sessions keep being
// relayed) and drain waits until no session is left or timeout expires. It
// returns the number of sessions still present.
func drain(eng drainTarget, setReady func(bool), timeout time.Duration, log *slog.Logger) int {
	setReady(false)
	eng.SetDraining(true)
	n := eng.Sessions()
	log.Info("draining", "sessions", n, "timeout", timeout.String())
	if n == 0 {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	tk := time.NewTicker(drainPoll)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			n = eng.Sessions()
			log.Warn("drain timeout reached", "sessions_remaining", n)
			return n
		case <-tk.C:
			if n = eng.Sessions(); n == 0 {
				log.Info("drain complete")
				return 0
			}
		}
	}
}

// listenUDP binds every address; on failure the sockets already opened are
// closed. The first socket is the primary one.
func listenUDP(addrs []string) ([]*net.UDPConn, error) {
	var conns []*net.UDPConn
	for _, a := range addrs {
		ua, err := net.ResolveUDPAddr("udp", a)
		var c *net.UDPConn
		if err == nil {
			c, err = net.ListenUDP("udp", ua)
		}
		if err != nil {
			for _, o := range conns {
				o.Close()
			}
			return nil, err
		}
		conns = append(conns, c)
	}
	return conns, nil
}
