package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const hardeningBase = `
mode: simple-1a
backends:
  - name: pgw-a
    control: "192.0.2.10:2123"
    user_plane: 192.0.2.11
routes:
  - imsi_prefix: "00101"
    backend: pgw-a
`

func TestSecurityDefaultsAndPLMNs(t *testing.T) {
	c, err := Parse([]byte(hardeningBase + "security:\n  allowed_plmns: [\"00101\", \"999990\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Security.EchoInterval != 60*time.Second {
		t.Fatalf("echo interval = %v, want 60s", c.Security.EchoInterval)
	}
	if len(c.Security.AllowedPLMNs) != 2 {
		t.Fatalf("plmns = %v", c.Security.AllowedPLMNs)
	}
}

func TestInvalidSecuritySettings(t *testing.T) {
	for name, sec := range map[string]string{
		"short plmn": "allowed_plmns: [\"0010\"]",
		"alpha plmn": "allowed_plmns: [\"0010a\"]",
		"neg echo":   "echo_interval: -1s",
	} {
		_, err := Parse([]byte(hardeningBase + "security:\n  " + sec + "\n"))
		if err == nil {
			t.Errorf("%s: expected error", name)
		} else if !strings.Contains(err.Error(), "security.") {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}

func TestTrustedSources(t *testing.T) {
	c, err := Parse([]byte(hardeningBase + "peers:\n  - name: partner-a\n    allowed_sources: [203.0.113.0/24]\n"))
	if err != nil {
		t.Fatal(err)
	}
	cc := Compile(c)
	for addr, want := range map[string]bool{
		"203.0.113.7":  true,  // peer
		"192.0.2.10":   true,  // backend control
		"192.0.2.11":   true,  // backend user plane
		"198.51.100.1": false, // stranger
	} {
		if got := cc.Trusted(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Trusted(%s) = %v, want %v", addr, got, want)
		}
	}
	if b, ok := cc.BackendFor(netip.MustParseAddr("192.0.2.11")); !ok || b.Name != "pgw-a" {
		t.Fatalf("BackendFor = %v %v", b, ok)
	}
}
