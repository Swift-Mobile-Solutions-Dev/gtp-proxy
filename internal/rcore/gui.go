package rcore

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	rc "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/webui"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
)

// GUIHandler builds the Web Config GUI (RBAC, audit log, staged apply, the
// roaming-core simulator) plus the gtp-proxy dry-run simulator at
// POST /api/v1/gtp/simulate. It returns nil when the GUI is disabled.
// Mount it on the admin listener at web_gui.path_prefix.
func (r *Runtime) GUIHandler() (http.Handler, error) {
	g := r.base.Load().RoamingCore.WebGUI
	if !g.Enabled {
		return nil, nil
	}
	authn, err := buildAuth(g.Auth, r.o.Getenv)
	if err != nil {
		return nil, err
	}
	opts := webui.Options{Store: r.shared, Auth: authn, Logger: r.o.Log}
	if r.health != nil {
		opts.Provider = healthFunc(r.health)
	}
	if r.Writable() {
		opts.Applier = webui.ApplierFunc(func(ctx context.Context, cfg *rc.Config, _ []byte) error {
			return r.Publish(ctx, cfg, "web-gui")
		})
	}
	ui, err := webui.New(opts)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	if !g.SimulatorDisabled {
		guard := &auth.Guard{Authn: authn, OnDeny: func(req *http.Request, p *auth.Principal, status int) {
			e := webui.Entry{Action: "access", Outcome: webui.OutcomeDenied, Actor: "unauthenticated", Role: auth.None.String(),
				Summary: req.Method + " " + req.URL.Path + " -> " + http.StatusText(status), Remote: req.RemoteAddr}
			if p != nil {
				e.Actor, e.Role = p.Subject, p.Role.String()
			}
			ui.Audit().Record(e)
		}}
		sim := SimulateHandler(r.o.Mgr.Current)
		mux.Handle("POST /api/v1/gtp/simulate", auth.SecurityHeaders(guard.Require(auth.Viewer, auth.CSRF(sim))))
	}
	mux.Handle("/", ui.Handler())
	return mux, nil
}

type healthFunc func() rc.Health

func (f healthFunc) Health() rc.Health { return f() }

// buildAuth turns the web_gui.auth settings into a roaming-core authenticator.
// Secrets come from the environment only.
func buildAuth(a config.GUIAuth, getenv func(string) string) (auth.Authenticator, error) {
	switch a.Mode {
	case config.AuthLoopback:
		return auth.Disabled{}, nil // fails closed for non-loopback clients
	case config.AuthStatic:
		var toks []auth.Token
		for _, t := range []struct {
			env, subject string
			role         auth.Role
		}{
			{a.ViewerTokenEnv, "viewer", auth.Viewer},
			{a.OperatorTokenEnv, "operator", auth.Operator},
			{a.AdminTokenEnv, "admin", auth.Admin},
		} {
			if t.env == "" {
				continue
			}
			v := getenv(t.env)
			if v == "" {
				return nil, fmt.Errorf("rcore: env var %s (web_gui %s token) is empty", t.env, t.subject)
			}
			toks = append(toks, auth.Token{Value: v, Subject: t.subject, Role: t.role})
		}
		return auth.NewStatic(toks, nil)
	case config.AuthOIDC:
		rm := make(map[string]auth.Role, len(a.OIDC.RoleMap))
		for claim, name := range a.OIDC.RoleMap {
			role, err := auth.ParseRole(name)
			if err != nil {
				return nil, err
			}
			rm[claim] = role
		}
		return auth.NewOIDC(auth.OIDCConfig{
			Issuer: a.OIDC.Issuer, Audience: a.OIDC.Audience, JWKSURL: a.OIDC.JWKSURL,
			RoleClaim: a.OIDC.RoleClaim, RoleMap: rm,
		})
	}
	return nil, errors.New("rcore: unknown web_gui auth mode")
}
