// Command gtp-proxy is a GTPv2-C / GTPv1-U roaming proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/admin"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/gtpc"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/gtpu"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/path"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/session"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("gtp-proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "configs/config.yaml", "path to YAML config file")
	validate := fs.Bool("validate", false, "validate the config file and exit")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "gtp-proxy", version)
		return 0
	}

	log := slog.New(slog.NewJSONHandler(stderr, nil))

	if *validate {
		if _, err := config.LoadFile(*cfgPath); err != nil {
			log.Error("config invalid", "path", *cfgPath, "error", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: OK\n", *cfgPath)
		return 0
	}

	mgr, err := config.NewManager(*cfgPath, log)
	if err != nil {
		log.Error("startup failed", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	cur := mgr.Current().Config
	// The bind address is fixed at startup; reloads change routing, modes and
	// limits only. The engine always runs so a reload that adds a simple-mode
	// route is served without a restart.
	addr, err := net.ResolveUDPAddr("udp", cur.Listeners.GTPC)
	var conn *net.UDPConn
	if err == nil {
		conn, err = net.ListenUDP("udp", addr)
	}
	if err != nil {
		log.Error("gtp-c listen failed", "addr", cur.Listeners.GTPC, "error", err)
		return 1
	}
	met := metrics.New()
	met.ConfigLoaded(mgr.Current().LoadedAt)
	mgr.Subscribe(func(_, n *config.CompiledConfig) { met.ConfigLoaded(n.LoadedAt) })

	aln, err := net.Listen("tcp", cur.Listeners.Admin)
	if err != nil {
		log.Error("admin listen failed", "addr", cur.Listeners.Admin, "error", err)
		return 1
	}
	var ready atomic.Bool

	// The GTP-U relay is the Full Mode dataplane. Like the bind address, it is
	// only started at startup.
	var eng *gtpc.Engine
	var dp session.DataplaneSync
	var relay *gtpu.Relay
	var upaths *path.Monitor
	if cur.Listeners.GTPU != "" {
		uaddr, uerr := net.ResolveUDPAddr("udp", cur.Listeners.GTPU)
		var uconn *net.UDPConn
		if uerr == nil {
			uconn, uerr = net.ListenUDP("udp", uaddr)
		}
		if uerr != nil {
			log.Error("gtp-u listen failed", "addr", cur.Listeners.GTPU, "error", uerr)
			return 1
		}
		relay, err = gtpu.New(uconn, gtpu.Options{
			Log: log,
			OnActivity: func(teid uint32, now time.Time) {
				eng.SessionTable().TouchU(teid, now)
			},
			Admit: gtpuAdmit(mgr.Current),
			OnEchoResponse: func(from netip.AddrPort, seq uint16, rec uint8, has bool) {
				upaths.Response(from, uint32(seq), rec, has, time.Now())
			},
		})
		if err != nil {
			log.Error("gtp-u relay failed", "error", err)
			return 1
		}
		dp = relay
	}
	// A new restart counter on every process start lets peers detect that the
	// proxy lost its state (TS 29.274 §8.5).
	eng, err = gtpc.New(conn, gtpc.Options{
		Config: mgr.Current, Log: log, Dataplane: dp, Metrics: met,
		Recovery: uint8(time.Now().Unix()),
	})
	if err != nil {
		log.Error("gtp-c engine failed", "error", err)
		return 1
	}
	if relay != nil {
		tg := &gtpuTargets{cur: mgr.Current, tbl: eng.SessionTable}
		upaths = path.New(path.Options{
			Proto:   "gtpu",
			SeqMask: 0xFFFF,
			Log:     log,
			Targets: tg.list,
			Send:    func(to netip.AddrPort, seq uint32) { relay.SendEchoRequest(to, uint16(seq)) },
			OnRTT:   func(_ netip.AddrPort, rtt time.Duration) { met.EchoRTT("gtpu", rtt) },
			OnState: func(p netip.AddrPort, up bool) {
				if b, ok := mgr.Current().BackendFor(p.Addr()); ok {
					met.PeerUp("gtpu", b.Name, up)
				} else if pr, ok := mgr.Current().PeerFor(p.Addr()); ok {
					met.PeerUp("gtpu", pr.Name, up)
				}
			},
			OnRestart: eng.RestartGTPU,
		})
		met.RegisterGTPU(relay.Snapshot)
		go upaths.Run(ctx, time.Second)
		go func() {
			if err := relay.Run(ctx); err != nil {
				log.Error("gtp-u relay stopped", "error", err)
			}
		}()
	}
	go func() {
		if err := eng.Run(ctx); err != nil {
			log.Error("gtp-c engine stopped", "error", err)
		}
	}()

	go func() {
		h := admin.Handler(admin.Options{Registry: met.Registry, Ready: func() error {
			if !ready.Load() || ctx.Err() != nil {
				return errors.New("starting or shutting down")
			}
			if mgr.Current() == nil {
				return errors.New("no config loaded")
			}
			return nil
		}})
		if err := admin.Serve(ctx, aln, h); err != nil {
			log.Error("admin server stopped", "error", err)
		}
	}()

	ready.Store(true)
	log.Info("gtp-proxy started", "version", version, "mode", cur.Mode, "admin", aln.Addr().String())
	mgr.Run(ctx, hup) // blocks until shutdown
	ready.Store(false)
	log.Info("shutting down")
	return 0
}
