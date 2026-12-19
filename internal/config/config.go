// Package config provides the typed YAML configuration for gtp-proxy,
// strict validation, a compiled (pre-indexed) form for hot-path lookups, and
// a hot-reload manager.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Operating modes.
const (
	ModeSimple1a = "simple-1a"
	ModeSimple1b = "simple-1b"
	ModeFull     = "full"
)

// Default listener addresses applied when a listener is omitted.
const (
	DefaultGTPCAddr  = ":2123"
	DefaultAdminAddr = ":9090"

	// DefaultEchoInterval is the default GTP Echo Request interval.
	DefaultEchoInterval = 60 * time.Second
)

// maxConfigBytes bounds the size of any config document we are willing to parse.
const maxConfigBytes = 1 << 20

// Config is the root of the YAML configuration.
type Config struct {
	Mode      string    `yaml:"mode"`
	Listeners Listeners `yaml:"listeners"`
	Peers     []Peer    `yaml:"peers"`
	Backends  []Backend `yaml:"backends"`
	Routes    []Route   `yaml:"routes"`
	Security  Security  `yaml:"security"`
	Reload    Reload    `yaml:"reload"`
}

// Listeners holds bind addresses ("host:port" or ":port").
type Listeners struct {
	GTPC  string `yaml:"gtp-c"` // GTPv2-C, default :2123
	GTPU  string `yaml:"gtp-u"` // GTPv1-U, e.g. :2152; required in full mode
	Admin string `yaml:"admin"` // admin/metrics HTTP, default :9090

	// GTPCAdvertise is the IP address written into rewritten C-plane F-TEIDs
	// (simple-1b). Optional when gtp-c binds a specific address.
	GTPCAdvertise string `yaml:"gtp-c-advertise,omitempty"`

	// GTPUAdvertise is the IP address written into rewritten user-plane
	// F-TEIDs (full mode). Defaults to a specific gtp-u bind address, then to
	// the C-plane advertise address.
	GTPUAdvertise string `yaml:"gtp-u-advertise,omitempty"`
}

// Peer is a named roaming peer.
type Peer struct {
	Name             string        `yaml:"name"`
	AllowedSources   []string      `yaml:"allowed_sources"` // CIDRs or bare IPs
	RateLimitPPS     int           `yaml:"rate_limit_pps"`  // 0 = use security default
	EchoInterval     time.Duration `yaml:"echo_interval"`
	RecoveryInterval time.Duration `yaml:"recovery_interval"`
}

// Backend is a named backend PGW.
type Backend struct {
	Name      string `yaml:"name"`
	Control   string `yaml:"control"`              // IP:port of GTPv2-C endpoint
	UserPlane string `yaml:"user_plane,omitempty"` // optional user-plane IP
}

// Route maps an IMSI prefix (and optional APN) to a backend.
type Route struct {
	IMSIPrefix string `yaml:"imsi_prefix"`
	APN        string `yaml:"apn,omitempty"` // exact, "*" or "*.suffix"; empty = any
	Backend    string `yaml:"backend"`
	Mode       string `yaml:"mode,omitempty"` // optional per-route override
}

// Security holds FS.20 baseline settings.
type Security struct {
	EnforcePeerAllowlist bool `yaml:"enforce_peer_allowlist"`
	MaxSessions          int  `yaml:"max_sessions"`
	// SessionIdleTTL reclaims (and tears down) sessions with no activity for
	// this long. 0 disables idle cleanup.
	SessionIdleTTL       time.Duration `yaml:"session_idle_ttl,omitempty"`
	DefaultRateLimitPPS  int           `yaml:"default_rate_limit_pps"`
	StrictIMSIValidation bool          `yaml:"strict_imsi_validation"`
	// AllowedPLMNs restricts Create Session Requests to IMSIs starting with
	// one of these MCC-MNC prefixes (5 or 6 digits). Empty allows all.
	AllowedPLMNs []string `yaml:"allowed_plmns,omitempty"`
	// EchoInterval is the default Echo Request interval for peers that do not
	// set their own (default 60s).
	EchoInterval time.Duration `yaml:"echo_interval,omitempty"`
}

// Reload configures optional HTTP config-pull. The bearer token is read from
// the environment variable named by BearerTokenEnv and never stored in YAML.
type Reload struct {
	URL            string        `yaml:"url,omitempty"`
	PollInterval   time.Duration `yaml:"poll_interval,omitempty"`
	BearerTokenEnv string        `yaml:"bearer_token_env,omitempty"`
}

// Parse decodes YAML strictly (unknown fields are errors), applies defaults
// and validates the result.
func Parse(data []byte) (*Config, error) {
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("config: document exceeds %d bytes", maxConfigBytes)
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config: empty document")
		}
		return nil, fmt.Errorf("config: parse: %w", err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// LoadFile reads, parses and validates the config at path.
func LoadFile(path string) (*Config, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return data, nil
}

func (c *Config) applyDefaults() {
	if c.Listeners.GTPC == "" {
		c.Listeners.GTPC = DefaultGTPCAddr
	}
	if c.Listeners.Admin == "" {
		c.Listeners.Admin = DefaultAdminAddr
	}
	if c.Security.EchoInterval == 0 {
		c.Security.EchoInterval = DefaultEchoInterval
	}
	if c.Reload.URL != "" && c.Reload.PollInterval == 0 {
		c.Reload.PollInterval = time.Minute
	}
}
