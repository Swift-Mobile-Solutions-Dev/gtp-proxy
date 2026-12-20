package rcore

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/guard"
)

// SimRequest is a dry-run Create Session evaluation.
type SimRequest struct {
	IMSI   string `json:"imsi"`
	APN    string `json:"apn"`
	Source string `json:"source,omitempty"` // optional peer source IP
}

// SimRoute describes one route considered by the lookup.
type SimRoute struct {
	IMSIPrefix string `json:"imsi_prefix"`
	APN        string `json:"apn,omitempty"`
	Backend    string `json:"backend"`
	Control    string `json:"control,omitempty"`
	Mode       string `json:"mode"`
}

// SimResult is what the proxy would do with the request. Nothing is sent and
// no session state is touched.
type SimResult struct {
	// Outcome is "forward", "drop: peer_not_allowed", "reject: invalid_imsi",
	// "reject: plmn_not_allowed" or "reject: no_route". The order of the checks
	// mirrors the Create Session handler.
	Outcome     string     `json:"outcome"`
	PLMNAllowed bool       `json:"plmn_allowed"`
	IMSIValid   bool       `json:"imsi_valid"`
	Peer        string     `json:"peer,omitempty"`
	Route       *SimRoute  `json:"route,omitempty"`
	Candidates  []SimRoute `json:"candidates"` // least to most specific
	Mode        string     `json:"mode,omitempty"`
	ConfigHash  string     `json:"config_hash"`
	LoadedAt    time.Time  `json:"loaded_at"`
}

// Simulate evaluates req against cc using the same checks and lookup as the
// live Create Session path (peer allowlist, IMSI validation, PLMN allowlist,
// IMSI/APN route and mode resolution).
func Simulate(cc *config.CompiledConfig, req SimRequest) (SimResult, error) {
	if err := validateSim(req); err != nil {
		return SimResult{}, err
	}
	res := SimResult{
		Candidates:  []SimRoute{},
		ConfigHash:  cc.Hash,
		LoadedAt:    cc.LoadedAt,
		IMSIValid:   guard.ValidIMSI(req.IMSI),
		PLMNAllowed: cc.PLMNAllowed(req.IMSI),
	}
	peerKnown := true
	if req.Source != "" {
		addr, _ := netip.ParseAddr(req.Source)
		if p, ok := cc.PeerFor(addr); ok {
			res.Peer = p.Name
		} else {
			peerKnown = false
		}
	}
	for _, m := range cc.Matcher.Candidates(req.IMSI, req.APN) {
		res.Candidates = append(res.Candidates, simRoute(m))
	}
	switch {
	case cc.Config.Security.EnforcePeerAllowlist && req.Source != "" && !peerKnown:
		res.Outcome = "drop: peer_not_allowed"
	case cc.Config.Security.StrictIMSIValidation && !res.IMSIValid:
		res.Outcome = "reject: invalid_imsi"
	case !res.PLMNAllowed:
		res.Outcome = "reject: plmn_not_allowed"
	default:
		m, ok := cc.Matcher.Lookup(req.IMSI, req.APN)
		if !ok || m.Backend == nil {
			res.Outcome = "reject: no_route"
			return res, nil
		}
		r := simRoute(m)
		res.Route, res.Mode, res.Outcome = &r, m.Mode, "forward"
	}
	return res, nil
}

func simRoute(m config.Match) SimRoute {
	r := SimRoute{IMSIPrefix: m.Route.IMSIPrefix, APN: m.Route.APN, Backend: m.Route.Backend, Mode: m.Mode}
	if m.Backend != nil {
		r.Control = m.Backend.Control
	}
	return r
}

func validateSim(req SimRequest) error {
	if req.IMSI == "" || len(req.IMSI) > 15 || strings.Trim(req.IMSI, "0123456789") != "" {
		return errors.New("imsi must be 1-15 digits")
	}
	if len(req.APN) > 100 || strings.ContainsAny(req.APN, " \t\r\n") {
		return errors.New("apn invalid")
	}
	if req.Source != "" {
		if _, err := netip.ParseAddr(req.Source); err != nil {
			return errors.New("source must be an IP address")
		}
	}
	return nil
}

// SimulateHandler serves POST requests with a SimRequest JSON body against the
// currently active config. The IMSI is never logged.
func SimulateHandler(current func() *config.CompiledConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req SimRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
			return
		}
		res, err := Simulate(current(), req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
