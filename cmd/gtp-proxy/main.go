// Command gtp-proxy is a GTPv2-C / GTPv1-U roaming proxy.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/admin"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/config"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/gtpc"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/gtpu"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/internal/rcore"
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

	// roaming-core's logger masks IMSIs, MSISDNs and credentials in every
	// message, attribute and error; its level can change at runtime.
	lg := logging.New(stderr, logging.Options{})
	log := lg.Logger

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

	// sigCtx fires on SIGINT/SIGTERM and starts the graceful drain; ctx is what
	// the components run on and is cancelled only once the drain is over.
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	cur := mgr.Current().Config
	// The bind address is fixed at startup; reloads change routing, modes and
	// limits only. The engine always runs so a reload that adds a simple-mode
	// route is served without a restart.
	cconns, err := listenUDP(cur.Listeners.GTPCBinds())
	if err != nil {
		log.Error("gtp-c listen failed", "addrs", cur.Listeners.GTPCBinds(), "error", err)
		return 1
	}
	// Admin (/metrics, /healthz, /readyz) is bound up front so a port clash
	// fails startup; it reports not-ready until everything is running.
	aln, err := net.Listen("tcp", cur.Listeners.Admin)
	if err != nil {
		log.Error("admin listen failed", "addr", cur.Listeners.Admin, "error", err)
		return 1
	}
	m := metrics.New()
	// The GTP-U relay is the Full Mode dataplane. Like the bind address, it is
	// only started at startup.
	var eng *gtpc.Engine
	var dp session.DataplaneSync
	var relay *gtpu.Relay
	if ubinds := cur.Listeners.GTPUBinds(); len(ubinds) > 0 {
		uconns, uerr := listenUDP(ubinds)
		if uerr != nil {
			log.Error("gtp-u listen failed", "addrs", ubinds, "error", uerr)
			return 1
		}
		pol := gtpu.PolicyFromConfig(cur.GTPU)
		relay, err = gtpu.New(uconns[0], gtpu.Options{
			ExtraConns: uconns[1:],
			Policy:     &pol,
			Log:        log,
			OnActivity: func(teid uint32, now time.Time) {
				eng.SessionTable().TouchU(teid, now)
			},
			Metrics: m,
			EchoIntervalFor: func(a netip.Addr) time.Duration {
				if p, ok := mgr.Current().PeerFor(a); ok {
					return p.EchoInterval
				}
				return 0
			},
			// A GTP-U peer whose Recovery changed lost its tunnels.
			OnPeerRestart: func(a netip.Addr) { eng.PurgePeer(a, metrics.PlaneUser) },
		})
		if err != nil {
			log.Error("gtp-u relay failed", "error", err)
			return 1
		}
		dp = relay
	}
	eng, err = gtpc.New(cconns[0], gtpc.Options{Config: mgr.Current, Log: log, Dataplane: dp, Metrics: m, ExtraConns: cconns[1:]})
	if err != nil {
		log.Error("gtp-c engine failed", "error", err)
		return 1
	}
	m.SetSessionsFunc(eng.Sessions)
	m.SetBackendSource(eng.BackendStates)
	if relay != nil {
		m.SetGTPUSource(func() metrics.GTPUCounters { return gtpuCounters(&relay.Stats) })
	}
	m.ConfigLoaded(mgr.Current().LoadedAt)
	if err := m.EnableSuite(); err != nil {
		log.Error("roaming-core metrics failed", "error", err)
		return 1
	}
	applyRuntimeSettings := func(c *config.CompiledConfig) {
		names := make([]string, 0, len(c.Config.Peers))
		for _, p := range c.Config.Peers {
			names = append(names, p.Name)
		}
		m.SyncPeers(names)
		if relay != nil {
			relay.SetPolicy(gtpu.PolicyFromConfig(c.Config.GTPU))
		}
		if err := lg.SetLevelString(c.Config.RoamingCore.LogLevel); err != nil {
			log.Warn("invalid log level ignored", "error", err)
		}
	}
	applyRuntimeSettings(mgr.Current())
	m.ObserveReload("file", float64(mgr.Current().LoadedAt.Unix()), nil)
	mgr.Subscribe(func(_, n *config.CompiledConfig) { m.ConfigLoaded(n.LoadedAt); applyRuntimeSettings(n) })
	mgr.SetResultHook(func(source string, err error) { m.ObserveReload(source, float64(time.Now().Unix()), err) })

	adm := admin.New(aln, m, log)
	rt, err := rcore.Start(ctx, rcore.Options{Mgr: mgr, Path: *cfgPath, Log: log})
	if err != nil {
		log.Error("roaming-core integration failed", "error", err)
		return 1
	}
	defer rt.Close()
	gui, err := rt.GUIHandler()
	if err != nil {
		log.Error("web gui failed", "error", err)
		return 1
	}
	if gui != nil {
		prefix := mgr.Current().Config.RoamingCore.WebGUI.PathPrefix
		adm.Mount(prefix, gui)
		log.Info("web config gui enabled", "path", prefix, "backend", rt.Backend(), "writable", rt.Writable())
	}
	go func() {
		if err := adm.Run(ctx); err != nil {
			log.Error("admin server stopped", "error", err)
		}
	}()
	if relay != nil {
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

	adm.SetReady(true)
	log.Info("gtp-proxy started", "version", version, "mode", cur.Mode, "admin", adm.Addr().String())
	// The yaml backend reloads on SIGHUP through the manager; sql and http hand
	// SIGHUP to the roaming-core runtime instead.
	var mgrHup <-chan os.Signal = hup
	if rt.Backend() != config.BackendYAML {
		mgrHup = nil
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hup:
					log.Info("SIGHUP received; reloading config")
					rt.Reload(ctx)
				}
			}
		}()
	}
	go func() {
		<-sigCtx.Done()
		stop() // a second signal terminates immediately
		log.Info("shutdown requested")
		drain(eng, adm.SetReady, mgr.Current().Config.DrainTimeout, log)
		cancel()
	}()
	mgr.Run(ctx, mgrHup) // blocks until the drain is over
	log.Info("shutting down")
	return 0
}
