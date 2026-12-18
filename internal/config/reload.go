package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Subscriber is invoked after a new config becomes active. old is nil for the
// first load. Subscribers run synchronously and serially; keep them fast.
type Subscriber func(old, new *CompiledConfig)

// Manager owns the active compiled config and reloads it from a file
// (SIGHUP) and, when configured, from an HTTP endpoint.
type Manager struct {
	path   string
	log    *slog.Logger
	client *http.Client
	cur    atomic.Pointer[CompiledConfig]

	mu       sync.Mutex // serialises reloads and guards the fields below
	subs     []Subscriber
	etag     string
	lastHash string
}

// NewManager loads and validates the initial config from path.
func NewManager(path string, log *slog.Logger) (*Manager, error) {
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{path: path, log: log, client: &http.Client{Timeout: 10 * time.Second}}
	if err := m.ReloadFile(); err != nil {
		return nil, err
	}
	return m, nil
}

// Current returns the active snapshot. It is lock-free and safe on the hot path.
func (m *Manager) Current() *CompiledConfig { return m.cur.Load() }

// Subscribe registers a callback for config updates.
func (m *Manager) Subscribe(fn Subscriber) {
	m.mu.Lock()
	m.subs = append(m.subs, fn)
	m.mu.Unlock()
}

// ReloadFile re-reads the config file. On any error the previous config stays
// active and the error is logged and returned.
func (m *Manager) ReloadFile() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := readFile(m.path)
	if err == nil {
		var c *Config
		if c, err = Parse(data); err == nil {
			// Forget remote state so the next pull re-asserts the remote config.
			m.etag, m.lastHash = "", ""
			m.install(c, hashBytes(data), "file")
			return nil
		}
	}
	m.log.Error("config reload rejected; keeping last known-good config",
		"source", "file", "path", m.path, "error", err)
	return err
}

// PullOnce fetches the remote config once. It returns changed=false when the
// server answers 304 or the body hash equals the last applied document.
func (m *Manager) PullOnce(ctx context.Context) (changed bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed, err = m.pull(ctx)
	if err != nil {
		m.log.Error("config reload rejected; keeping last known-good config",
			"source", "http", "error", err)
	}
	return changed, err
}

func (m *Manager) pull(ctx context.Context) (bool, error) {
	cur := m.cur.Load()
	rc := cur.Config.Reload
	if rc.URL == "" {
		return false, errors.New("config: http reload not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rc.URL, nil)
	if err != nil {
		return false, err
	}
	if rc.BearerTokenEnv != "" {
		tok := os.Getenv(rc.BearerTokenEnv)
		if tok == "" {
			return false, fmt.Errorf("config: env var %s (bearer token) is empty", rc.BearerTokenEnv)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if m.etag != "" {
		req.Header.Set("If-None-Match", m.etag)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return false, nil
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("config: http pull: unexpected status %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxConfigBytes+1))
	if err != nil {
		return false, err
	}
	hash := hashBytes(data)
	if hash == m.lastHash {
		m.etag = resp.Header.Get("ETag")
		return false, nil
	}
	c, err := Parse(data)
	if err != nil {
		return false, err
	}
	// The pull settings stay under local control so a remote document cannot
	// redirect or disable its own source.
	c.Reload = rc
	m.etag, m.lastHash = resp.Header.Get("ETag"), hash
	m.install(c, hash, "http")
	return true, nil
}

// install swaps in the new config and notifies subscribers. m.mu must be held.
func (m *Manager) install(c *Config, hash, source string) {
	cc := Compile(c)
	cc.Hash = hash
	old := m.cur.Swap(cc)
	m.log.Info("config loaded", "source", source, "sha256", hash,
		"mode", c.Mode, "routes", len(c.Routes), "peers", len(c.Peers), "backends", len(c.Backends))
	for _, fn := range m.subs {
		fn(old, cc)
	}
}

// Run handles reload triggers until ctx is done: values received on sighup
// trigger a file reload, and the HTTP poller (when configured) runs on the
// configured interval. The interval is re-read each cycle so file reloads can
// change it.
func (m *Manager) Run(ctx context.Context, sighup <-chan os.Signal) {
	timer := time.NewTimer(m.pollDelay())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sighup:
			m.log.Info("SIGHUP received; reloading config")
			_ = m.ReloadFile()
		case <-timer.C:
			if m.Current().Config.Reload.URL != "" {
				_, _ = m.PullOnce(ctx)
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(m.pollDelay())
	}
}

func (m *Manager) pollDelay() time.Duration {
	if r := m.Current().Config.Reload; r.URL != "" && r.PollInterval > 0 {
		return r.PollInterval
	}
	return time.Hour // idle; re-evaluated after every event
}
