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
	DefaultAdminAddr = "127.0.0.1:9090"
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

	// DrainTimeout bounds the graceful SIGTERM drain: new Create Session
	// Requests are refused while existing sessions wind down. 0 = 30s.
	DrainTimeout time.Duration `yaml:"drain_timeout,omitempty"`
	// Failover tunes backend health handling for multi-backend routes.
	Failover Failover `yaml:"failover,omitempty"`
	// Overload configures TS 29.274 Overload Control Information.
	Overload Overload `yaml:"overload,omitempty"`
	// GTPU configures the GTPv1-U relay path MTU and QoS behaviour.
	GTPU GTPU `yaml:"gtpu,omitempty"`

	// RoamingCore configures the roaming-core integration (config backends,
	// Web Config GUI, simulator). Optional.
	RoamingCore RoamingCore `yaml:"roaming_core,omitempty"`
}

// Listeners holds bind addresses ("host:port" or ":port").
type Listeners struct {
	GTPC  string `yaml:"gtp-c"` // GTPv2-C, default :2123
	GTPU  string `yaml:"gtp-u"` // GTPv1-U, e.g. :2152; required in full mode
	Admin string `yaml:"admin"` // admin/metrics HTTP, default 127.0.0.1:9090 (loopback; unauthenticated)

	// GTPCAdvertise is the IP address written into rewritten C-plane F-TEIDs
	// (simple-1b). Optional when gtp-c binds a specific address.
	GTPCAdvertise string `yaml:"gtp-c-advertise,omitempty"`

	// GTPUAdvertise is the IP address written into rewritten user-plane
	// F-TEIDs (full mode). Defaults to a specific gtp-u bind address, then to
	// the C-plane advertise address.
	GTPUAdvertise string `yaml:"gtp-u-advertise,omitempty"`

	// GTPCAddrs / GTPUAddrs bind several addresses (e.g. one IPv4 and one IPv6
	// socket for dual-stack). They are mutually exclusive with gtp-c / gtp-u.
	GTPCAddrs []string `yaml:"gtp-c-addrs,omitempty"`
	GTPUAddrs []string `yaml:"gtp-u-addrs,omitempty"`

	// GTPCAdvertiseV6 / GTPUAdvertiseV6 are the IPv6 counterparts of the
	// advertise addresses: F-TEIDs facing an IPv6 peer use them, those facing
	// an IPv4 peer use gtp-c-advertise / gtp-u-advertise.
	GTPCAdvertiseV6 string `yaml:"gtp-c-advertise-v6,omitempty"`
	GTPUAdvertiseV6 string `yaml:"gtp-u-advertise-v6,omitempty"`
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
	Backend    string `yaml:"backend,omitempty"`
	// Backends is an ordered/weighted pool, an alternative to Backend: lower
	// priority values are preferred; weight spreads load within a priority.
	Backends []RouteBackend `yaml:"backends,omitempty"`
	Mode     string         `yaml:"mode,omitempty"` // optional per-route override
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
	// AllowedPLMNs restricts Create Session Requests to subscribers whose IMSI
	// starts with one of these MCC+MNC values (5 or 6 digits). Empty = any.
	AllowedPLMNs []string `yaml:"allowed_plmns,omitempty"`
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
func Parse(data []byte) (*Config, error) { return parse(data, nil) }

// ParseRemote is Parse for documents obtained from a remote source: the
// locally controlled sections (reload, roaming_core) are taken from local so a
// remote document can neither redirect its own source nor change the GUI.
func ParseRemote(data []byte, local *Config) (*Config, error) { return parse(data, local) }

func parse(data []byte, local *Config) (*Config, error) {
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
	if local != nil {
		c.Reload, c.RoamingCore = local.Reload, local.RoamingCore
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
	if c.Listeners.GTPC == "" && len(c.Listeners.GTPCAddrs) == 0 {
		c.Listeners.GTPC = DefaultGTPCAddr
	}
	if c.Listeners.Admin == "" {
		c.Listeners.Admin = DefaultAdminAddr
	}
	if c.Reload.URL != "" && c.Reload.PollInterval == 0 {
		c.Reload.PollInterval = time.Minute
	}
	c.applyCarrierDefaults()
	c.RoamingCore.applyDefaults()
}
