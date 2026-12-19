package gtpc

import (
	"net/netip"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
)

// Drop causes reported in metrics (GSMA FS.20 drop accounting).
const (
	dropMalformed     = "malformed"
	dropNoConfig      = "no_config"
	dropUnsupported   = "unsupported_type"
	dropNotAllowed    = "not_allowed"
	dropRateLimited   = "rate_limited"
	dropSpoofed       = "spoofed_source"
	dropUnmatched     = "unmatched_response"
	dropTxnFull       = "txn_full"
	dropBadResponse   = "bad_response"
	dropInvalidIMSI   = "invalid_imsi"
	dropPLMNNotListed = "plmn_not_allowed"

	labelUnknown = "unknown"
)

// peerLabel names src for metrics and logs: the configured peer or backend
// name, else "unknown" (bounded cardinality).
func peerLabel(cfg *config.CompiledConfig, a netip.Addr) string {
	if cfg == nil {
		return labelUnknown
	}
	if p, ok := cfg.PeerFor(a); ok {
		return p.Name
	}
	if b, ok := cfg.BackendFor(a); ok {
		return b.Name
	}
	return labelUnknown
}

// drop counts a message dropped without an answer.
func (e *Engine) drop(src netip.Addr, cause string) {
	e.Stats.Dropped.Add(1)
	e.m.Drop(peerLabel(e.cfg(), src), cause)
}

// forwarded counts a relayed message.
func (e *Engine) forwarded(src netip.Addr) {
	e.Stats.Forwarded.Add(1)
	e.m.Routed(peerLabel(e.cfg(), src))
}

// rejectFor answers a request with cause and accounts it as a security drop.
func (e *Engine) rejectFor(why string, src netip.AddrPort, reqType uint8, teid, seq uint32, cause uint8) {
	e.m.Drop(peerLabel(e.cfg(), src.Addr()), why)
	e.reject(src, reqType, teid, seq, cause)
}

// admit applies the FS.20 source controls to one inbound datagram: the peer
// allowlist (configured peers and backends are trusted) and the per-peer
// token bucket. Backends are trusted infrastructure and are not rate limited.
func (e *Engine) admit(cfg *config.CompiledConfig, src netip.Addr, now time.Time) bool {
	sec := &cfg.Config.Security
	if _, ok := cfg.BackendFor(src); ok {
		return true
	}
	peer, known := cfg.PeerFor(src)
	if !known && sec.EnforcePeerAllowlist {
		e.drop(src, dropNotAllowed)
		e.log.Warn("message from source outside allowlist", "src", src)
		return false
	}
	key, pps := src.String(), sec.DefaultRateLimitPPS
	if known {
		key = peer.Name
		if peer.RateLimitPPS > 0 {
			pps = peer.RateLimitPPS
		}
	}
	if !e.lim.Allow(key, pps, now) {
		e.drop(src, dropRateLimited)
		return false
	}
	return true
}
