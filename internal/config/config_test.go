package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validYAML = `
mode: full
listeners:
  gtp-u: ":2152"
peers:
  - name: p1
    allowed_sources: ["198.51.100.0/24", "203.0.113.5"]
    echo_interval: 30s
backends:
  - name: b1
    control: "192.0.2.10:2123"
    user_plane: 192.0.2.11
  - name: b2
    control: "192.0.2.20:2123"
    user_plane: 192.0.2.21
routes:
  - imsi_prefix: "00101"
    backend: b1
  - imsi_prefix: "001010123"
    backend: b2
  - imsi_prefix: "001010123"
    apn: "internet.example"
    backend: b1
  - imsi_prefix: "99999"
    apn: "*.test.example"
    backend: b2
security:
  enforce_peer_allowlist: true
`

func TestParseValid(t *testing.T) {
	c, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listeners.GTPC != DefaultGTPCAddr || c.Listeners.Admin != DefaultAdminAddr {
		t.Errorf("defaults not applied: %+v", c.Listeners)
	}
	if c.Listeners.Admin != "127.0.0.1:9090" {
		t.Errorf("admin must default to loopback, got %q", c.Listeners.Admin)
	}
	if c.Peers[0].EchoInterval != 30*time.Second {
		t.Errorf("echo interval = %v", c.Peers[0].EchoInterval)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Error("empty document accepted")
	}
	if _, err := Parse([]byte("mode: full\nbogus: 1\n")); err == nil {
		t.Error("unknown field accepted")
	}
}

// mutate replaces old with new in validYAML and expects Parse to fail with want.
func TestValidationFailures(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"bad mode", "mode: full", "mode: weird", "mode"},
		{"missing gtp-u in full", `  gtp-u: ":2152"`, `  gtp-c: ":2123"`, "gtp-u is required"},
		{"bad listener port", `":2152"`, `":99999"`, "invalid port"},
		{"bad cidr", "198.51.100.0/24", "198.51.100.0/33", "allowed source"},
		{"bad ip", "203.0.113.5", "203.0.113.x", "allowed source"},
		{"dup peer", "peers:\n  - name: p1", "peers:\n  - name: p1\n    allowed_sources: [\"192.0.2.1\"]\n  - name: p1", "duplicate name"},
		{"dup backend", "  - name: b2", "  - name: b1", "duplicate name"},
		{"unknown backend", "backend: b2\n  - imsi_prefix: \"001010123\"\n    apn", "backend: nope\n  - imsi_prefix: \"001010123\"\n    apn", "unknown backend"},
		{"short prefix", `"99999"`, `"999"`, "imsi_prefix"},
		{"non-digit prefix", `"99999"`, `"9999x"`, "imsi_prefix"},
		{"overlap same prefix+apn", "  - imsi_prefix: \"99999\"\n    apn: \"*.test.example\"", "  - imsi_prefix: \"00101\"", "overlaps"},
		{"bad apn wildcard", `"*.test.example"`, `"foo*bar"`, "apn"},
		{"bad route mode", "    apn: \"*.test.example\"\n    backend: b2", "    apn: \"*.test.example\"\n    backend: b2\n    mode: x", "mode"},
		{"control without port", `"192.0.2.10:2123"`, `"192.0.2.10"`, "control"},
		{"bad user plane", "192.0.2.11", "nothing", "user_plane"},
		{"neg sessions", "enforce_peer_allowlist: true", "max_sessions: -1", "max_sessions"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(validYAML, tc.old) {
				t.Fatalf("test bug: %q not in base config", tc.old)
			}
			_, err := Parse([]byte(strings.Replace(validYAML, tc.old, tc.new, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestRouteModeOverrideNeedsGTPU(t *testing.T) {
	y := `
mode: simple-1a
backends:
  - {name: b, control: "192.0.2.10:2123", user_plane: 192.0.2.11}
routes:
  - {imsi_prefix: "00101", backend: b, mode: full}
`
	if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "gtp-u") {
		t.Fatalf("err = %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(y, "mode: simple-1a", "mode: simple-1a\nlisteners: {gtp-u: \":2152\"}", 1))); err != nil {
		t.Fatal(err)
	}
}

func TestFullModeRequiresUserPlane(t *testing.T) {
	y := strings.Replace(validYAML, "    user_plane: 192.0.2.21\n", "", 1)
	if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "user_plane") {
		t.Fatalf("err = %v", err)
	}
}

func TestReloadValidation(t *testing.T) {
	base := strings.Replace(validYAML, "mode: full", "mode: full\nreload:\n  %s", 1)
	cases := []struct {
		name, reload string
		ok           bool
	}{
		{"https ok", "url: https://config.example.net/c.yaml\n  bearer_token_env: TOK", true},
		{"loopback http token ok", "url: http://127.0.0.1:8080/c\n  bearer_token_env: TOK", true},
		{"http token rejected", "url: http://config.example.net/c\n  bearer_token_env: TOK", false},
		{"bad scheme", "url: ftp://x/y", false},
		{"token without url", "bearer_token_env: TOK", false},
	}
	for _, tc := range cases {
		_, err := Parse([]byte(strings.Replace(base, "%s", tc.reload, 1)))
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}

func TestMatcherLongestPrefixAndAPN(t *testing.T) {
	c, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	m := Compile(c).Matcher
	cases := []struct{ imsi, apn, backend string }{
		{"001019999999999", "x", "b1"},                // /5 prefix
		{"001010123456789", "other", "b2"},            // longer prefix, any-APN
		{"001010123456789", "internet.example", "b1"}, // exact APN beats any
		{"001010123456789", "INTERNET.example", "b1"}, // case-insensitive
		{"999990000000001", "ims.test.example", "b2"}, // wildcard
		{"999990000000001", "ims.other.example", ""},  // no APN match
		{"310150000000001", "", ""},                   // no prefix match
		{"0010", "x", ""},                             // too short
	}
	for _, tc := range cases {
		got, ok := m.Lookup(tc.imsi, tc.apn)
		if tc.backend == "" {
			if ok {
				t.Errorf("Lookup(%q,%q) matched %s", tc.imsi, tc.apn, got.Backend.Name)
			}
			continue
		}
		if !ok || got.Backend.Name != tc.backend {
			t.Errorf("Lookup(%q,%q) = %v,%v want %s", tc.imsi, tc.apn, got.Backend, ok, tc.backend)
		}
		if got.Mode != ModeFull {
			t.Errorf("mode = %s", got.Mode)
		}
	}
}

func TestLongerPrefixWithoutAPNMatchFallsBack(t *testing.T) {
	y := `
mode: simple-1a
backends:
  - {name: a, control: "192.0.2.10:2123"}
  - {name: b, control: "192.0.2.20:2123"}
routes:
  - {imsi_prefix: "00101", backend: a}
  - {imsi_prefix: "0010101", apn: "only.example", backend: b}
`
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	m := Compile(c).Matcher
	if r, _ := m.Lookup("001010100000001", "nope"); r.Backend.Name != "a" {
		t.Errorf("fallback = %s", r.Backend.Name)
	}
	if r, _ := m.Lookup("001010100000001", "only.example"); r.Backend.Name != "b" {
		t.Errorf("specific = %s", r.Backend.Name)
	}
}

func TestPerRouteModeOverride(t *testing.T) {
	y := strings.Replace(validYAML, "mode: full", "mode: simple-1b", 1)
	c, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	m := Compile(c).Matcher
	if r, _ := m.Lookup("001010000000001", ""); r.Mode != ModeSimple1b {
		t.Errorf("mode = %s", r.Mode)
	}
}

func TestPeerFor(t *testing.T) {
	c, _ := Parse([]byte(validYAML))
	cc := Compile(c)
	for ip, want := range map[string]bool{
		"198.51.100.77": true, "203.0.113.5": true, "::ffff:203.0.113.5": true,
		"203.0.113.6": false, "192.0.2.1": false,
	} {
		if _, ok := cc.PeerFor(netip.MustParseAddr(ip)); ok != want {
			t.Errorf("PeerFor(%s) = %v", ip, ok)
		}
	}
}

func TestExampleConfigIsValidAndHygienic(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "config.example.yaml")
	if _, err := LoadFile(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	for _, bad := range []string{"10.", "172.16.", "192.168."} {
		if strings.Contains(string(data), bad) {
			t.Errorf("example contains private address prefix %q", bad)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	c, _ := Parse([]byte(validYAML))
	m := Compile(c).Matcher
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m.Lookup("001010123456789", "internet.example")
	}
}
