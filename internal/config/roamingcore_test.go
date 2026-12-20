package config

import (
	"strings"
	"testing"
)

const rcBase = `
mode: simple-1a
backends: [{name: pgw-a, control: "192.0.2.10:2123"}]
routes: [{imsi_prefix: "00101", backend: pgw-a}]
`

func TestRoamingCoreValidation(t *testing.T) {
	cases := []struct {
		name, extra, wantErr string
	}{
		{"absent section keeps defaults", "", ""},
		{"sql ok", "roaming_core: {backend: sql, sql: {driver: sqlite, dsn_env: X}}", ""},
		{"sql needs dsn env", "roaming_core: {backend: sql, sql: {driver: sqlite}}", "dsn_env"},
		{"unknown backend", "roaming_core: {backend: etcd}", "backend"},
		{"http needs reload url", "roaming_core: {backend: http}", "reload.url"},
		{"sql settings without sql backend", "roaming_core: {sql: {driver: pgx, dsn_env: X}}", "sql set"},
		{"gui static ok", "roaming_core: {web_gui: {enabled: true, auth: {mode: static, admin_token_env: T}}}", ""},
		{"gui needs auth mode", "roaming_core: {web_gui: {enabled: true}}", "auth.mode"},
		{"gui static needs a token", "roaming_core: {web_gui: {enabled: true, auth: {mode: static}}}", "token_env"},
		{"gui oidc needs issuer", "roaming_core: {web_gui: {enabled: true, auth: {mode: oidc}}}", "issuer"},
		{"gui prefix shadows metrics", "roaming_core: {web_gui: {enabled: true, path_prefix: /metrics, auth: {mode: loopback}}}", "path_prefix"},
		{"bad log level", "roaming_core: {log_level: loud}", "log_level"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := Parse([]byte(rcBase + c.extra))
			if c.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if cfg.RoamingCore.Backend != BackendYAML && !strings.Contains(c.extra, "backend:") {
					t.Fatalf("default backend = %q", cfg.RoamingCore.Backend)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, c.wantErr)
			}
		})
	}
}

func TestCandidatesOrder(t *testing.T) {
	cfg, err := Parse([]byte(`
mode: simple-1a
backends: [{name: a, control: "192.0.2.1:2123"}, {name: b, control: "192.0.2.2:2123"}]
routes:
  - {imsi_prefix: "00101", backend: a}
  - {imsi_prefix: "00101", apn: "*.example", backend: b}
  - {imsi_prefix: "001010123", apn: "x.example", backend: b}
`))
	if err != nil {
		t.Fatal(err)
	}
	m := Compile(cfg).Matcher
	got := m.Candidates("001010123000001", "x.example")
	if len(got) != 3 || got[0].Route.APN != "" || got[1].Route.APN != "*.example" || got[2].Route.IMSIPrefix != "001010123" {
		t.Fatalf("candidates = %+v", got)
	}
	live, _ := m.Lookup("001010123000001", "x.example")
	if got[len(got)-1].Route != live.Route {
		t.Fatal("last candidate must equal the live lookup result")
	}
}
