// Package admin serves the operational HTTP endpoints: /metrics, /healthz
// and /readyz.
package admin

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
)

// Server is the admin HTTP server.
type Server struct {
	ln    net.Listener
	srv   *http.Server
	log   *slog.Logger
	mux   *http.ServeMux
	ready atomic.Bool
}

// Mount serves h under prefix (for example "/config"), stripping the prefix.
// prefix must start with "/" and not end with one. Call it before Run.
func (s *Server) Mount(prefix string, h http.Handler) {
	s.mux.Handle(prefix+"/", http.StripPrefix(prefix, h))
	s.mux.Handle(prefix, http.RedirectHandler(prefix+"/", http.StatusMovedPermanently))
}

// New builds a server on an already bound listener. /readyz answers 503 until
// SetReady(true) is called.
func New(ln net.Listener, m *metrics.Metrics, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	mux := http.NewServeMux()
	s := &Server{ln: ln, log: log, mux: mux}
	if m != nil {
		mux.Handle("GET /metrics", m.Handler())
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

// SetReady flips the readiness state (listeners up, config loaded).
func (s *Server) SetReady(v bool) { s.ready.Store(v) }

// Addr returns the bound address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Run serves until ctx is cancelled, then shuts down gracefully.
func (s *Server) Run(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(sctx)
	}()
	err := s.srv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	return err
}
