package config

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"time"
)

// CompiledConfig is an immutable snapshot with pre-built lookup structures.
// It is safe for concurrent reads and must not be mutated after Compile.
type CompiledConfig struct {
	Config   *Config
	Matcher  *Matcher
	Hash     string // SHA256 of the source document, if known
	LoadedAt time.Time

	peers    []compiledPeer
	backends map[netip.Addr]*Backend // by control and user-plane IP
}

type compiledPeer struct {
	peer     *Peer
	prefixes []netip.Prefix
}

// Compile builds the lookup structures for an already validated config.
func Compile(c *Config) *CompiledConfig {
	cc := &CompiledConfig{Config: c, LoadedAt: time.Now()}
	backends := make(map[string]*Backend, len(c.Backends))
	for i := range c.Backends {
		backends[c.Backends[i].Name] = &c.Backends[i]
	}
	cc.Matcher = newMatcher(c, backends)
	cc.backends = make(map[netip.Addr]*Backend, 2*len(c.Backends))
	for i := range c.Backends {
		b := &c.Backends[i]
		if ap, err := netip.ParseAddrPort(b.Control); err == nil {
			cc.backends[ap.Addr().Unmap()] = b
		}
		if a, err := netip.ParseAddr(b.UserPlane); err == nil {
			cc.backends[a.Unmap()] = b
		}
	}
	for i := range c.Peers {
		cp := compiledPeer{peer: &c.Peers[i]}
		for _, s := range c.Peers[i].AllowedSources {
			if p, err := parseSource(s); err == nil {
				cp.prefixes = append(cp.prefixes, p)
			}
		}
		cc.peers = append(cc.peers, cp)
	}
	return cc
}

// PeerFor returns the peer whose allowed sources contain addr.
func (cc *CompiledConfig) PeerFor(addr netip.Addr) (*Peer, bool) {
	addr = addr.Unmap()
	for i := range cc.peers {
		for _, p := range cc.peers[i].prefixes {
			if p.Contains(addr) {
				return cc.peers[i].peer, true
			}
		}
	}
	return nil, false
}

// BackendFor returns the configured backend whose control or user-plane
// address is addr. Backends are trusted sources in addition to peers.
func (cc *CompiledConfig) BackendFor(addr netip.Addr) (*Backend, bool) {
	b, ok := cc.backends[addr.Unmap()]
	return b, ok
}

// Trusted reports whether addr belongs to a configured peer or backend.
func (cc *CompiledConfig) Trusted(addr netip.Addr) bool {
	if _, ok := cc.PeerFor(addr); ok {
		return true
	}
	_, ok := cc.BackendFor(addr)
	return ok
}

func hashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Match is the result of a routing lookup.
type Match struct {
	Route   *Route
	Backend *Backend
	Mode    string // effective mode (route override or global)
}

type entry struct {
	apn   string // normalised; "" = any
	match Match
}

// Matcher performs longest-prefix IMSI matching with APN refinement.
type Matcher struct {
	byPrefix map[string][]entry
	lens     []int // distinct prefix lengths, descending
}

func newMatcher(c *Config, backends map[string]*Backend) *Matcher {
	m := &Matcher{byPrefix: map[string][]entry{}}
	seenLen := map[int]bool{}
	for i := range c.Routes {
		r := &c.Routes[i]
		m.byPrefix[r.IMSIPrefix] = append(m.byPrefix[r.IMSIPrefix], entry{
			apn:   normAPN(r.APN),
			match: Match{Route: r, Backend: backends[r.Backend], Mode: r.effectiveMode(c.Mode)},
		})
		seenLen[len(r.IMSIPrefix)] = true
	}
	for l := maxIMSILen; l > 0; l-- {
		if seenLen[l] {
			m.lens = append(m.lens, l)
		}
	}
	return m
}

func normAPN(a string) string {
	a = strings.ToLower(a)
	if a == "*" {
		return ""
	}
	return a
}

// apnScore ranks how specifically pattern matches apn: 0 = no match,
// 1 = any, 2+ = wildcard (longer suffix wins), exact is highest.
func apnScore(pattern, apn string) int {
	switch {
	case pattern == "":
		return 1
	case pattern == apn:
		return 1 << 20
	case strings.HasPrefix(pattern, "*") && strings.HasSuffix(apn, pattern[1:]):
		return 2 + len(pattern)
	}
	return 0
}

// Lookup finds the best route for imsi and apn: the longest IMSI prefix that
// has an APN-compatible route wins; within a prefix exact APN beats wildcard
// beats any. Ties resolve to the earliest route. strings.ToLower does not
// allocate when apn is already lower case.
func (m *Matcher) Lookup(imsi, apn string) (Match, bool) {
	apn = strings.ToLower(apn)
	for _, l := range m.lens {
		if l > len(imsi) {
			continue
		}
		best, bestScore := -1, 0
		es := m.byPrefix[imsi[:l]]
		for i := range es {
			if s := apnScore(es[i].apn, apn); s > bestScore {
				best, bestScore = i, s
			}
		}
		if best >= 0 {
			return es[best].match, true
		}
	}
	return Match{}, false
}
