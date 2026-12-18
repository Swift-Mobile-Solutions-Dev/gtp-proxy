# gtp-proxy

Open-source, carrier-grade **GTPv2-C & GTPv1-U roaming proxy** written in Go (built on `wmnsk/go-gtp`).

`gtp-proxy` enables MNOs, MVNOs, and sponsor networks to route S8 home-routed roaming sessions by **IMSI prefix** and **APN** to multiple backend PGWs — supporting both lightweight control-plane breakout and full control + user-plane multiplexing.

## Modes of Operation

### 1. Simple Mode (Control-Plane Breakout, Direct GTP-U)
Best when backend PGWs have directly reachable GRX/IPX addresses (e.g., spare IR.21 PGW IPs):
- **Mode 1A (Full Passthrough Breakout):** Routes `Create Session Request` by IMSI prefix / APN to the target backend PGW while preserving both SGW and PGW F-TEIDs. Subsequent `Modify Bearer`, `Delete Session`, and all `GTP-U` traffic flow **directly SGW ↔ PGW**.
- **Mode 1B (C-Plane Anchored, U-Plane Direct):** Anchors `GTPv2-C` on the proxy IP (rewriting C-TEIDs) so the roaming peer sees a single S8-C endpoint, while preserving PGW U-plane F-TEIDs so `GTP-U` flows **directly SGW ↔ PGW**.

### 2. Full Mode (Back-to-Back GTPv2-C + GTPv1-U Proxy)
Best when a sponsor network has no spare IR.21 IPs or needs to multiplex multiple backend PGWs behind a single external IP:
- Full back-to-back `GTPv2-C` TEID rewriting with a sharded concurrent session table.
- Userspace `GTPv1-U` (:2152) TEID relay with pooled buffers and low-overhead packet forwarding.
- **v0.2 Roadmap:** Optional eBPF/XDP fast-path offload for high-throughput GTP-U relay.

## Carrier-Grade Baseline (v0.1)
- **Live Config Reload:** YAML configuration with atomic `SIGHUP` reload and optional HTTP config-pull reload.
- **3GPP Lifecycle:** GTPv2-C & GTPv1-U Echo Request/Response and Recovery restart-counter tracking.
- **GSMA FS.20 Baseline:** Peer IP allowlists, source-IP anti-spoofing, IMSI/MCC-MNC sanity checks, per-peer rate limiting, and malformed-packet telemetry.
- **Observability:** Structured JSON logging, Prometheus `/metrics`, and `/healthz` / `/readyz` probes.
- **Packaging:** Distroless Docker image, hardened systemd unit, Helm chart, and automated SGW ↔ Proxy ↔ multi-PGW E2E interop tests in CI.

## Quickstart

```bash
# Build (Go 1.23+)
go build -o bin/gtp-proxy ./cmd/gtp-proxy

# Validate configuration
./bin/gtp-proxy --config /etc/gtp-proxy/config.yaml --validate

# Run
./bin/gtp-proxy --config /etc/gtp-proxy/config.yaml
```

## Roadmap & Plan

See [`docs/PLAN.md`](docs/PLAN.md) for the v0.1 architecture, design decisions, and live milestone tracker.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
