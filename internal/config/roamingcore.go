package config

import (
	"strings"
	"time"
)

// Config backends selectable through roaming_core.backend.
const (
	BackendYAML = "yaml"
	BackendSQL  = "sql"
	BackendHTTP = "http"
)

// Web GUI authentication modes.
const (
	AuthStatic   = "static"
	AuthOIDC     = "oidc"
	AuthLoopback = "loopback"
)

// RoamingCore configures the integration with the shared roaming-core
// library: the pluggable config backend, the embeddable Web Config GUI with
// RBAC and audit log, and the dry-run route simulator. Every field is optional;
// an omitted section keeps the classic behaviour (YAML file, optional
// `reload:` HTTP pull, no GUI).
type RoamingCore struct {
	// Backend selects where the live configuration comes from: "yaml"
	// (default), "sql" or "http". The YAML file named by -config is always the
	// bootstrap document (listeners, security, mode and the settings below).
	Backend string `yaml:"backend,omitempty"`
	// SQL configures backend "sql". The DSN is read from the environment.
	SQL SQLBackend `yaml:"sql,omitempty"`
	// WebGUI mounts the embeddable Web Config GUI and simulator on the admin
	// listener.
	WebGUI WebGUI `yaml:"web_gui,omitempty"`
	// LogLevel sets the initial log level (debug, info, warn, error).
	LogLevel string `yaml:"log_level,omitempty"`
}

// SQLBackend configures the SQL config store (PostgreSQL, MySQL or SQLite).
// With this backend the routing tables (backends and IMSI routes) live in the
// database; everything else still comes from the YAML bootstrap file.
type SQLBackend struct {
	Driver       string        `yaml:"driver,omitempty"`        // pgx, mysql or sqlite
	DSNEnv       string        `yaml:"dsn_env,omitempty"`       // env var holding the DSN (never put a DSN in YAML)
	PollInterval time.Duration `yaml:"poll_interval,omitempty"` // default 30s
	AutoMigrate  bool          `yaml:"auto_migrate,omitempty"`  // create/upgrade the schema at startup
}

// WebGUI configures the Web Config GUI.
type WebGUI struct {
	Enabled bool `yaml:"enabled,omitempty"`
	// PathPrefix is where the GUI is mounted on the admin listener
	// (default /config).
	PathPrefix string  `yaml:"path_prefix,omitempty"`
	Auth       GUIAuth `yaml:"auth,omitempty"`
	// SimulatorDisabled turns off POST <prefix>/api/v1/gtp/simulate.
	SimulatorDisabled bool `yaml:"simulator_disabled,omitempty"`
}

// GUIAuth selects how GUI callers are authenticated. Secrets are read from
// the named environment variables, never from YAML.
type GUIAuth struct {
	// Mode is "static" (bearer tokens), "oidc" or "loopback" (no credentials;
	// only loopback clients are accepted).
	Mode string `yaml:"mode,omitempty"`
	// Static bearer tokens, one environment variable per role (min 16 bytes).
	ViewerTokenEnv   string `yaml:"viewer_token_env,omitempty"`
	OperatorTokenEnv string `yaml:"operator_token_env,omitempty"`
	AdminTokenEnv    string `yaml:"admin_token_env,omitempty"`
	OIDC             OIDC   `yaml:"oidc,omitempty"`
}

// OIDC configures JWT bearer validation against an identity provider.
type OIDC struct {
	Issuer    string            `yaml:"issuer,omitempty"`
	Audience  string            `yaml:"audience,omitempty"`
	JWKSURL   string            `yaml:"jwks_url,omitempty"`
	RoleClaim string            `yaml:"role_claim,omitempty"`
	RoleMap   map[string]string `yaml:"role_map,omitempty"` // claim value -> viewer|operator|admin
}

// DefaultGUIPrefix is the default mount point of the Web Config GUI.
const DefaultGUIPrefix = "/config"

func (rc *RoamingCore) applyDefaults() {
	if rc.Backend == "" {
		rc.Backend = BackendYAML
	}
	if rc.Backend == BackendSQL && rc.SQL.PollInterval == 0 {
		rc.SQL.PollInterval = 30 * time.Second
	}
	if rc.WebGUI.Enabled && rc.WebGUI.PathPrefix == "" {
		rc.WebGUI.PathPrefix = DefaultGUIPrefix
	}
}

func (c *Config) validateRoamingCore(add func(string, ...any)) {
	rc := c.RoamingCore
	switch rc.Backend {
	case "", BackendYAML:
	case BackendSQL:
		if rc.SQL.Driver == "" || rc.SQL.DSNEnv == "" {
			add("roaming_core.sql: driver and dsn_env are required")
		}
		if rc.SQL.PollInterval < 0 {
			add("roaming_core.sql.poll_interval must be >= 0")
		}
	case BackendHTTP:
		if c.Reload.URL == "" {
			add("roaming_core.backend http requires reload.url")
		}
	default:
		add("roaming_core.backend %q invalid (want %s, %s or %s)", rc.Backend, BackendYAML, BackendSQL, BackendHTTP)
	}
	if rc.Backend != BackendSQL && (rc.SQL != SQLBackend{}) {
		add("roaming_core.sql set but backend is %q", rc.Backend)
	}
	switch strings.ToLower(rc.LogLevel) {
	case "", "debug", "info", "warn", "warning", "error":
	default:
		add("roaming_core.log_level %q invalid", rc.LogLevel)
	}
	if rc.WebGUI.Enabled {
		validateGUI(rc.WebGUI, add)
	}
}

func validateGUI(g WebGUI, add func(string, ...any)) {
	if g.PathPrefix == "" {
		g.PathPrefix = DefaultGUIPrefix
	}
	if !strings.HasPrefix(g.PathPrefix, "/") || strings.HasSuffix(g.PathPrefix, "/") || strings.ContainsAny(g.PathPrefix, " {}") ||
		g.PathPrefix == "/metrics" || g.PathPrefix == "/healthz" || g.PathPrefix == "/readyz" {
		add("roaming_core.web_gui.path_prefix %q must start with '/', not end with '/' and not shadow /metrics, /healthz or /readyz", g.PathPrefix)
	}
	a := g.Auth
	switch a.Mode {
	case AuthStatic:
		if a.ViewerTokenEnv == "" && a.OperatorTokenEnv == "" && a.AdminTokenEnv == "" {
			add("roaming_core.web_gui.auth: static mode needs at least one *_token_env")
		}
	case AuthOIDC:
		if a.OIDC.Issuer == "" || a.OIDC.Audience == "" {
			add("roaming_core.web_gui.auth.oidc: issuer and audience are required")
		}
		for claim, role := range a.OIDC.RoleMap {
			switch role {
			case "viewer", "operator", "admin":
			default:
				add("roaming_core.web_gui.auth.oidc.role_map[%q]: role %q invalid", claim, role)
			}
		}
	case AuthLoopback:
	default:
		add("roaming_core.web_gui.auth.mode %q invalid (want %s, %s or %s)", a.Mode, AuthStatic, AuthOIDC, AuthLoopback)
	}
}
