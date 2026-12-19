package session

import "net/netip"

// PurgePeer removes every session that has ip as its SGW or PGW control
// address (the peer restarted and lost its state) and returns their final
// state so the other side can be told to release the PDN connection.
func (t *Table) PurgePeer(ip netip.Addr) []View {
	ip = ip.Unmap()
	var out []View
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, s := range sh.all {
			if s.Peer[SGW].Addr().Unmap() == ip || s.Peer[PGW].Addr().Unmap() == ip {
				out = append(out, s.viewLocked())
				t.removeLocked(s)
			}
		}
		sh.mu.Unlock()
	}
	return out
}

// Peers returns the distinct control-plane peer addresses of active sessions
// and the distinct user-plane peer addresses of their bearers. It is meant
// for periodic path probing, not the packet path.
func (t *Table) Peers() (control []netip.AddrPort, user []netip.Addr) {
	cs := map[netip.AddrPort]struct{}{}
	us := map[netip.Addr]struct{}{}
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, s := range sh.all {
			if !s.active {
				continue
			}
			cs[s.Peer[SGW]], cs[s.Peer[PGW]] = struct{}{}, struct{}{}
			for _, b := range s.bearers {
				for _, ep := range b.peer {
					if ep.Addr.IsValid() {
						us[ep.Addr.Unmap()] = struct{}{}
					}
				}
			}
		}
		sh.mu.Unlock()
	}
	for a := range cs {
		control = append(control, a)
	}
	for a := range us {
		user = append(user, a)
	}
	return control, user
}
