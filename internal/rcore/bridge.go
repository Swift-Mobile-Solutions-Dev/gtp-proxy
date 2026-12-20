// Package rcore integrates gtp-proxy with the shared roaming-core library:
// pluggable config backends (YAML+fsnotify, SQL, HTTP), the embeddable Web
// Config GUI with RBAC/audit, the dry-run route simulator and the shared
// metric/log conventions.
package rcore

import (
	"fmt"
	"net/netip"

	rc "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
)

// ToShared projects a gtp-proxy config onto the shared roaming-core schema so
// the Web GUI, the generic simulator and the testkit contract can operate on
// it. The mapping is lossy by design (listeners, security limits and per-route
// modes have no shared equivalent) and is only used as a read model for the
// yaml and http backends:
//
//   - backends become shared peers (name, control address);
//   - every route becomes an IMSI-prefix route; routes with an APN also become
//     APN routes;
//   - peers' allowed_sources become allowlist CIDRs and security.allowed_plmns
//     become allowlist IMSI prefixes;
//   - the effective mode is exposed as a boolean mode flag.
func ToShared(c *config.Config) *rc.Config { return toShared(c, true) }

// ToSharedSQL is the document used to seed an empty SQL store: the sql backend
// carries IMSI-prefix routes only, so APN-qualified routes are left out (and
// can be re-created as IMSI routes in the database).
func ToSharedSQL(c *config.Config) *rc.Config { return toShared(c, false) }

func toShared(c *config.Config, withAPN bool) *rc.Config {
	out := &rc.Config{Modes: map[string]bool{c.Mode: true}}
	for _, b := range c.Backends {
		out.Peers = append(out.Peers, rc.Peer{Name: b.Name, Address: b.Control})
	}
	for _, r := range c.Routes {
		name := r.IMSIPrefix
		prio := 1
		if r.APN != "" && r.APN != "*" {
			if !withAPN {
				continue
			}
			prio = 0
			out.Routes.APN = append(out.Routes.APN, rc.Route{Match: r.APN, Peer: r.Primary(), Name: name})
		}
		out.Routes.IMSI = append(out.Routes.IMSI, rc.Route{Match: r.IMSIPrefix, Peer: r.Primary(), Priority: prio, Name: name})
	}
	seen := map[string]bool{}
	for _, p := range c.Peers {
		for _, s := range p.AllowedSources {
			cidr := s
			if a, err := netip.ParseAddr(s); err == nil {
				cidr = netip.PrefixFrom(a, a.BitLen()).String()
			}
			if !seen[cidr] {
				seen[cidr] = true
				out.Allowlist.CIDRs = append(out.Allowlist.CIDRs, cidr)
			}
		}
	}
	out.Allowlist.IMSIPrefixes = append(out.Allowlist.IMSIPrefixes, c.Security.AllowedPLMNs...)
	return out
}

// Overlay builds the effective gtp-proxy config for the sql backend: base
// supplies everything the shared schema cannot express (listeners, security,
// mode, peers, per-backend user_plane, route modes) and shared supplies the
// routing tables. The result is validated by the caller.
//
// Shared GT and APN routes have no gtp-proxy equivalent (a route needs an
// IMSI prefix) and are rejected rather than silently dropped.
func Overlay(base *config.Config, shared *rc.Config) (*config.Config, error) {
	if len(shared.Routes.GT) > 0 || len(shared.Routes.APN) > 0 {
		return nil, fmt.Errorf("rcore: routes.gt and routes.apn are not supported by gtp-proxy (use routes.imsi)")
	}
	out := *base
	baseBackends := make(map[string]config.Backend, len(base.Backends))
	for _, b := range base.Backends {
		baseBackends[b.Name] = b
	}
	out.Backends = make([]config.Backend, 0, len(shared.Peers))
	for _, p := range shared.Peers {
		b := baseBackends[p.Name] // keeps user_plane when the name is known
		b.Name, b.Control = p.Name, p.Address
		out.Backends = append(out.Backends, b)
	}
	baseRoutes := make(map[string]config.Route, len(base.Routes))
	for _, r := range base.Routes {
		if r.APN == "" {
			baseRoutes[r.IMSIPrefix+"|"+r.Primary()] = r
		}
	}
	out.Routes = make([]config.Route, 0, len(shared.Routes.IMSI))
	for _, r := range shared.Routes.IMSI {
		nr := baseRoutes[r.Match+"|"+r.Peer] // keeps the per-route mode override and backend pool
		nr.IMSIPrefix, nr.APN = r.Match, ""
		if len(nr.Backends) == 0 {
			nr.Backend = r.Peer
		}
		out.Routes = append(out.Routes, nr)
	}
	if len(shared.Allowlist.IMSIPrefixes) > 0 {
		out.Security.AllowedPLMNs = append([]string(nil), shared.Allowlist.IMSIPrefixes...)
	}
	// Keep the process-level settings under local control.
	out.RoamingCore, out.Reload = base.RoamingCore, base.Reload
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return &out, nil
}
