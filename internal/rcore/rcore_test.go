package rcore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rc "github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/testkit"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/rcore"
)

const baseYAML = `
mode: simple-1a
listeners:
  gtp-c: ":2123"
  admin: "127.0.0.1:9090"
peers:
  - name: partner-a
    allowed_sources: ["198.51.100.0/24", "203.0.113.10"]
backends:
  - name: pgw-a
    control: "192.0.2.10:2123"
  - name: pgw-b
    control: "192.0.2.20:2123"
routes:
  - imsi_prefix: "00101"
    backend: pgw-a
  - imsi_prefix: "001010123"
    apn: "internet.example"
    backend: pgw-b
    mode: simple-1b
security:
  enforce_peer_allowlist: true
  strict_imsi_validation: true
  allowed_plmns: ["00101"]
`

func mustParse(t *testing.T, y string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestToSharedIsValid(t *testing.T) {
	s := rcore.ToShared(mustParse(t, baseYAML))
	if err := s.Validate(); err != nil {
		t.Fatalf("projection must satisfy the shared schema: %v", err)
	}
	if len(s.Peers) != 2 || len(s.Routes.IMSI) != 2 || len(s.Routes.APN) != 1 {
		t.Fatalf("unexpected projection: %+v", s)
	}
	if got := s.Allowlist.CIDRs; len(got) != 2 || got[1] != "203.0.113.10/32" {
		t.Fatalf("bare IPs must become /32 CIDRs: %v", got)
	}
}

func TestOverlay(t *testing.T) {
	base := mustParse(t, baseYAML)
	shared := &rc.Config{
		Peers:  []rc.Peer{{Name: "pgw-a", Address: "192.0.2.30:2123"}},
		Routes: rc.Routes{IMSI: []rc.Route{{Match: "00101", Peer: "pgw-a"}}},
	}
	got, err := rcore.Overlay(base, shared)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Backends) != 1 || got.Backends[0].Control != "192.0.2.30:2123" || len(got.Routes) != 1 {
		t.Fatalf("routing tables not taken from the shared config: %+v", got)
	}
	if got.Mode != "simple-1a" || !got.Security.EnforcePeerAllowlist || len(got.Peers) != 1 {
		t.Fatal("bootstrap settings must be preserved")
	}

	bad := *shared
	bad.Routes = rc.Routes{IMSI: shared.Routes.IMSI, APN: []rc.Route{{Match: "internet", Peer: "pgw-a"}}}
	if _, err := rcore.Overlay(base, &bad); err == nil {
		t.Fatal("apn routes must be rejected, not silently dropped")
	}
}

func TestSimulate(t *testing.T) {
	cc := config.Compile(mustParse(t, baseYAML))
	cases := []struct {
		name string
		req  rcore.SimRequest
		want string
		mode string
		pfx  string
	}{
		{"prefix route", rcore.SimRequest{IMSI: "001010000000001", APN: "any", Source: "198.51.100.7"}, "forward", "simple-1a", "00101"},
		{"apn refinement and mode override", rcore.SimRequest{IMSI: "001010123000001", APN: "Internet.Example"}, "forward", "simple-1b", "001010123"},
		{"unknown peer", rcore.SimRequest{IMSI: "001010000000001", Source: "192.0.2.99"}, "drop: peer_not_allowed", "", ""},
		{"plmn rejected", rcore.SimRequest{IMSI: "310150000000001"}, "reject: plmn_not_allowed", "", ""},
		{"invalid imsi", rcore.SimRequest{IMSI: "00101"}, "reject: invalid_imsi", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := rcore.Simulate(cc, c.req)
			if err != nil {
				t.Fatal(err)
			}
			if got.Outcome != c.want || got.Mode != c.mode {
				t.Fatalf("outcome=%q mode=%q, want %q/%q", got.Outcome, got.Mode, c.want, c.mode)
			}
			if c.pfx != "" && got.Route.IMSIPrefix != c.pfx {
				t.Fatalf("route %+v, want prefix %s", got.Route, c.pfx)
			}
		})
	}
	// The simulator must agree with the live matcher.
	got, _ := rcore.Simulate(cc, rcore.SimRequest{IMSI: "001010123000001", APN: "internet.example"})
	live, _ := cc.Matcher.Lookup("001010123000001", "internet.example")
	if got.Route.Backend != live.Backend.Name || len(got.Candidates) != 2 || got.Candidates[1].IMSIPrefix != "001010123" {
		t.Fatalf("candidates=%+v live=%s", got.Candidates, live.Backend.Name)
	}
	if _, err := rcore.Simulate(cc, rcore.SimRequest{IMSI: "abc"}); err == nil {
		t.Fatal("non-numeric IMSI must be rejected")
	}
}

// newManager writes base to a temp file and loads it.
func newManager(t *testing.T, y string) (*config.Manager, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr, err := config.NewManager(path, slog.New(slog.NewTextHandler(testWriter{t}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return mgr, path
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestYAMLBackendFsnotifyReloadAndFailClosed(t *testing.T) {
	mgr, path := newManager(t, baseYAML)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt, err := rcore.Start(ctx, rcore.Options{Mgr: mgr, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	before := mgr.Current()

	// A valid edit is picked up without SIGHUP.
	if err := os.WriteFile(path, []byte(strings.Replace(baseYAML, "192.0.2.20:2123", "192.0.2.21:2123", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "fsnotify reload", func() bool { return mgr.Current() != before })
	if got := mgr.Current().Config.Backends[1].Control; got != "192.0.2.21:2123" {
		t.Fatalf("control=%s", got)
	}
	eventually(t, "shared view update", func() bool {
		s := rt.Shared().Load()
		return s != nil && s.Value.Peers[1].Address == "192.0.2.21:2123"
	})

	// An invalid edit keeps the last-known-good config.
	good := mgr.Current()
	if err := os.WriteFile(path, []byte(strings.Replace(baseYAML, "backend: pgw-a", "backend: nope", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if mgr.Current() != good {
		t.Fatal("invalid config replaced the active one")
	}
}

func sqlYAML(t *testing.T) string {
	t.Helper()
	return baseYAML + `
roaming_core:
  backend: sql
  sql:
    driver: sqlite
    dsn_env: GTP_PROXY_TEST_DSN
    poll_interval: 50ms
    auto_migrate: true
`
}

func startSQL(t *testing.T) (*rcore.Runtime, *config.Manager) {
	t.Helper()
	mgr, path := newManager(t, sqlYAML(t))
	dsn := "file:" + filepath.Join(t.TempDir(), "cfg.db")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rt, err := rcore.Start(ctx, rcore.Options{Mgr: mgr, Path: path, Getenv: func(string) string { return dsn }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rt.Close)
	return rt, mgr
}

func TestSQLBackendSeedsAndPublishes(t *testing.T) {
	rt, mgr := startSQL(t)
	if rt.Shared().Load() == nil || len(mgr.Current().Config.Routes) != 1 {
		t.Fatal("empty database must be seeded with the bootstrap IMSI routes (APN-qualified routes are not seeded)")
	}
	next := &rc.Config{
		Peers:  []rc.Peer{{Name: "pgw-z", Address: "192.0.2.50:2123"}},
		Routes: rc.Routes{IMSI: []rc.Route{{Match: "00101", Peer: "pgw-z"}}},
	}
	if err := rt.Publish(context.Background(), next, "test"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "sql revision activation", func() bool {
		c := mgr.Current().Config
		return len(c.Backends) == 1 && c.Backends[0].Name == "pgw-z"
	})
}

// TestRoamingCoreContract runs the shared roaming-core conformance helpers
// against the real sql reload path, the log pipeline and the metrics endpoint.
func TestRoamingCoreContract(t *testing.T) {
	rt, _ := startSQL(t)
	a := &rc.Config{
		Peers:  []rc.Peer{{Name: "pgw-a", Address: "192.0.2.10:2123"}},
		Routes: rc.Routes{IMSI: []rc.Route{{Match: "00101", Peer: "pgw-a"}}},
	}
	b := &rc.Config{
		Peers:  []rc.Peer{{Name: "pgw-a", Address: "192.0.2.10:2123"}, {Name: "pgw-b", Address: "192.0.2.20:2123"}},
		Routes: rc.Routes{IMSI: []rc.Route{{Match: "00101", Peer: "pgw-a"}, {Match: "99999", Peer: "pgw-b"}}},
	}
	invalid := &rc.Config{Routes: rc.Routes{IMSI: []rc.Route{{Match: "00101", Peer: "ghost"}}}}
	reload := func(ctx context.Context, cfg *rc.Config) error { return rt.Publish(ctx, cfg, "testkit") }

	testkit.AssertReloadAtomic(t, rt.Shared(), reload, []*rc.Config{a, b}, testkit.ReloadOptions{Iterations: 6})
	testkit.AssertInvalidReloadRejected(t, rt.Shared(), reload, invalid)

	testkit.AssertLogsMasked(t, func(w io.Writer) *slog.Logger {
		return logging.New(w, logging.Options{}).Logger
	})
}

func TestGUIAuthSimulatorAndAudit(t *testing.T) {
	y := baseYAML + `
roaming_core:
  web_gui:
    enabled: true
    auth:
      mode: static
      viewer_token_env: T_VIEWER
      admin_token_env: T_ADMIN
`
	mgr, path := newManager(t, y)
	env := map[string]string{"T_VIEWER": "viewer-token-0123456789", "T_ADMIN": "admin-token-0123456789"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt, err := rcore.Start(ctx, rcore.Options{Mgr: mgr, Path: path, Getenv: func(k string) string { return env[k] }})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	h, err := rt.GUIHandler()
	if err != nil || h == nil {
		t.Fatalf("handler=%v err=%v", h, err)
	}
	if rt.Writable() {
		t.Fatal("the yaml backend must be read-only in the GUI")
	}

	do := func(method, target, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RemoteAddr = "192.0.2.77:4000"
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	sim := `{"imsi":"001010123000001","apn":"internet.example"}`
	if rec := do("POST", "/api/v1/gtp/simulate", "", sim); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous simulate: %d", rec.Code)
	}
	rec := do("POST", "/api/v1/gtp/simulate", "viewer-token-0123456789", sim)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer simulate: %d %s", rec.Code, rec.Body)
	}
	var res rcore.SimResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || res.Outcome != "forward" || res.Route.Backend != "pgw-b" {
		t.Fatalf("result=%+v err=%v", res, err)
	}
	if rec := do("GET", "/api/v1/config", "viewer-token-0123456789", ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer config: %d", rec.Code)
	}
	if rec := do("GET", "/api/v1/audit", "viewer-token-0123456789", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer must not read the audit log: %d", rec.Code)
	}
	rec = do("GET", "/api/v1/audit", "admin-token-0123456789", "")
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("denied")) {
		t.Fatalf("admin audit must list the denied access: %d %s", rec.Code, rec.Body)
	}
	if rec := do("PUT", "/api/v1/staged", "viewer-token-0123456789", "{}"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer must not stage changes: %d", rec.Code)
	}
}

func TestGUIDisabledAndMissingSecret(t *testing.T) {
	mgr, path := newManager(t, baseYAML)
	rt, err := rcore.Start(context.Background(), rcore.Options{Mgr: mgr, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if h, err := rt.GUIHandler(); h != nil || err != nil {
		t.Fatalf("gui must be off by default: %v %v", h, err)
	}

	mgr2, path2 := newManager(t, baseYAML+"\nroaming_core:\n  web_gui:\n    enabled: true\n    auth:\n      mode: static\n      admin_token_env: UNSET_TOKEN\n")
	rt2, err := rcore.Start(context.Background(), rcore.Options{Mgr: mgr2, Path: path2, Getenv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.Close()
	if _, err := rt2.GUIHandler(); err == nil {
		t.Fatal("an empty token env var must fail closed")
	}
}
