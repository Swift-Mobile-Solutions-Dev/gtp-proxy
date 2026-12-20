package config

import "net/netip"

func (cc *CompiledConfig) indexBackends(c *Config, backends map[string]*Backend) {
	cc.backendByAP = make(map[netip.AddrPort]string, len(c.Backends))
	cc.poolByAddr = map[netip.Addr]string{}
	ctl := func(name string) (netip.AddrPort, bool) {
		b := backends[name]
		if b == nil {
			return netip.AddrPort{}, false
		}
		ap, err := netip.ParseAddrPort(b.Control)
		if err != nil {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	for i := range c.Backends {
		if ap, ok := ctl(c.Backends[i].Name); ok {
			cc.backendByAP[ap] = c.Backends[i].Name
		}
	}
	for i := range c.Routes {
		if len(c.Routes[i].Members()) < 2 {
			continue
		}
		for _, m := range c.Routes[i].Members() {
			if ap, ok := ctl(m.Name); ok {
				cc.poolByAddr[ap.Addr()] = m.Name
			}
		}
	}
}

// BackendName returns the backend whose control endpoint is ap.
func (cc *CompiledConfig) BackendName(ap netip.AddrPort) (string, bool) {
	n, ok := cc.backendByAP[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
	return n, ok
}

// PoolBackend returns the backend of a multi-member route pool reachable at
// addr (used to attribute Echo results).
func (cc *CompiledConfig) PoolBackend(addr netip.Addr) (string, bool) {
	n, ok := cc.poolByAddr[addr.Unmap()]
	return n, ok
}

// PoolEndpoints lists the control endpoints of every multi-member pool
// backend, for Echo monitoring.
func (cc *CompiledConfig) PoolEndpoints() []netip.AddrPort {
	var out []netip.AddrPort
	for ap, n := range cc.backendByAP {
		if _, ok := cc.poolByAddr[ap.Addr()]; ok && cc.poolByAddr[ap.Addr()] == n {
			out = append(out, ap)
		}
	}
	return out
}
