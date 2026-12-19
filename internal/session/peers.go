package session

import "net/netip"

// Purged is a session removed because one of its peers restarted.
type Purged struct {
	View View
	// Restarted[side] is true when that side's control or user-plane address
	// is the restarted peer; the other side is still alive and must be told
	// to release the session.
	Restarted [2]bool
}

// RemoveByPeer removes every session that has addr as its control-plane or
// user-plane peer on either side (used when a Recovery restart counter
// change shows that the peer lost its state).
func (t *Table) RemoveByPeer(addr netip.Addr) []Purged {
	addr = addr.Unmap()
	var out []Purged
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, s := range sh.all {
			var hit [2]bool
			for side := SGW; side <= PGW; side++ {
				hit[side] = s.Peer[side].Addr().Unmap() == addr
				for _, b := range s.bearers {
					if b.peer[side].Addr.Unmap() == addr {
						hit[side] = true
					}
				}
			}
			if !hit[SGW] && !hit[PGW] {
				continue
			}
			out = append(out, Purged{View: s.viewLocked(), Restarted: hit})
			t.removeLocked(s)
		}
		sh.mu.Unlock()
	}
	return out
}

// PeerAddrs returns the set of addresses that sessions refer to, as control
// or user-plane peers.
func (t *Table) PeerAddrs() map[netip.Addr]struct{} {
	m := make(map[netip.Addr]struct{})
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		for _, s := range sh.all {
			m[s.Peer[SGW].Addr().Unmap()] = struct{}{}
			m[s.Peer[PGW].Addr().Unmap()] = struct{}{}
			for _, b := range s.bearers {
				m[b.peer[SGW].Addr.Unmap()] = struct{}{}
				m[b.peer[PGW].Addr.Unmap()] = struct{}{}
			}
		}
		sh.mu.Unlock()
	}
	return m
}
