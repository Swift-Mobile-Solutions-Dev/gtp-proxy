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

	peers []compiledPeer
	plmns map[string]struct{}

	backendByAP map[netip.AddrPort]string // every backend's control endpoint
	poolByAddr  map[netip.Addr]string     // backends of multi-member pools, by IP
}

// PLMNAllowed reports whether imsi belongs to security.allowed_plmns. An empty
// allowlist admits every IMSI. Both 5 and 6 digit PLMN entries are matched.
func (cc *CompiledConfig) PLMNAllowed(imsi string) bool {
	if len(cc.plmns) == 0 {
		return true
	}
	for _, n := range [2]int{5, 6} {
		if len(imsi) >= n {
			if _, ok := cc.plmns[imsi[:n]]; ok {
				return true
			}
		}
	}
	return false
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
	cc.indexBackends(c, backends)
	if len(c.Security.AllowedPLMNs) > 0 {
		cc.plmns = make(map[string]struct{}, len(c.Security.AllowedPLMNs))
		for _, p := range c.Security.AllowedPLMNs {
			cc.plmns[p] = struct{}{}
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

func hashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Match is the result of a routing lookup.
type Match struct {
	Route   *Route
	Backend *Backend // preferred backend (first of Pool)
	Mode    string   // effective mode (route override or global)
	// Pool is the route's backends ordered by priority; a plain `backend:`
	// yields a pool of one.
	Pool []PoolMember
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
		pool := resolvePool(r, backends)
		var primary *Backend
		if len(pool) > 0 {
			primary = pool[0].Backend
		}
		m.byPrefix[r.IMSIPrefix] = append(m.byPrefix[r.IMSIPrefix], entry{
			apn:   normAPN(r.APN),
			match: Match{Route: r, Backend: primary, Mode: r.effectiveMode(c.Mode), Pool: pool},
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
