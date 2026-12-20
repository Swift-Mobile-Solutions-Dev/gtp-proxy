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

## Carrier-Grade Extensions

All of these are optional and off (or behave as before) unless configured; see the commented examples in [`configs/config.example.yaml`](configs/config.example.yaml).

- **Multi-backend failover pools (`routes[].backends`):** a route can list `backends: [{name, priority, weight}]` instead of the single `backend:`. A new Create Session Request goes to the lowest `priority` value that is healthy; within a priority the first pick rotates by `weight` (weighted round-robin) and the remaining backends are failover candidates. A backend is skipped while it is marked down: after a failed send or an unanswered Create Session (the request moves to the next backend after one T3 instead of retransmitting to a dead peer, with freshly rewritten F-TEIDs), or after missed Echo Requests (Echo monitoring covers every backend of a multi-member pool). Any response or Echo Response from the backend marks it up again; if every backend is down all are tried. `failover.down_for` (default `30s`) bounds a send/timeout down mark. Sessions already established are never moved. The `sql` config backend carries one backend per route; keep pools in `yaml`/`http`.
- **Multi-IP / dual-stack binding:** `listeners.gtp-c-addrs` and `listeners.gtp-u-addrs` bind several sockets (e.g. `["192.0.2.1:2123", "[2001:db8::1]:2123"]`; mutually exclusive with `gtp-c`/`gtp-u`). Replies leave through the socket that received the request; proxy-originated traffic uses the first socket able to reach the peer's address family. `gtp-c-advertise-v6` / `gtp-u-advertise-v6` are written into F-TEIDs facing IPv6 peers, `gtp-c-advertise` / `gtp-u-advertise` into those facing IPv4 peers.
- **Overload Control Information (3GPP TS 29.274 §12.3):** the OCI IE (type 180, with Sequence Number 183, Overload Reduction Metric 182 and Period of Validity as an EPC Timer 156) received from a backend is tracked per backend until it expires (stale sequence numbers are ignored). While a backend is overloaded, new Create Session Requests are routed around it with probability `metric / 100`; if no other backend is left they are refused with cause 73 (*No resources available*). Existing sessions are untouched. The backend's OCI is not forwarded to the SGW. With `overload.emit_oci: true` the proxy adds its own OCI to Create Session Responses (relayed and locally generated rejects) while the session table is at least `session_utilization_pct` full or per-peer rate limiting drops at least `rate_limit_drops_per_sec` requests per second. Metrics: `gtp_backend_up`, `gtp_backend_oci_active`, `gtp_backend_oci_reduction_percent`, `gtp_oci_shed_requests_total`, `gtp_oci_sent_total`, `gtp_local_oci_reduction_percent`, `gtp_backend_failovers_total`.
- **Graceful drain (`drain_timeout`, default `30s`):** on `SIGTERM`/`SIGINT` `/readyz` turns unready at once and new Create Session Requests are refused with cause 73 while existing sessions keep flowing (GTP-U, Modify Bearer, Delete Session, Echo). The process exits when the session table is empty or `drain_timeout` expires, whichever comes first; remaining sessions are then torn down as before. A second signal exits immediately. `gtp_draining` reports the state.
- **GTP-U path MTU / DF (`gtpu.path_mtu`):** the relay compares IP + UDP + GTP-U + inner packet with the MTU of the egress path (IPv4 or IPv6 outer header, extension headers included). Oversize packets that cannot be fragmented (inner IPv4 with DF, any IPv6) are dropped (`gtpu_dropped_packets_total{cause="mtu_exceeded"}`); with `gtpu.icmp_errors: true` the sender gets ICMP *Fragmentation Needed* / *Packet Too Big* through its own tunnel (`gtpu_icmp_errors_total`, rate-limited like Error Indications, never in reply to ICMP errors or fragments). Oversize IPv4 packets without DF are forwarded and fragmented by the outer IP layer (`oversize_policy: forward`, default) or dropped (`oversize_policy: drop`).
- **DSCP preservation (`gtpu.preserve_dscp: true`):** the DSCP of the inner IPv4 TOS / IPv6 Traffic Class is applied to the outbound GTP-U/UDP packet with per-packet `IP_TOS` / `IPV6_TCLASS` control messages (Linux; other platforms forward unmarked). ECN bits are not copied. Changes to the `gtpu:` section apply on config reload; listeners still need a restart.

## roaming-core Integration

`gtp-proxy` shares its configuration, observability and operator UX primitives with the rest of the roaming suite through [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core). Everything is optional and off by default; existing configs and CLI flags behave as before. See the commented `roaming_core:` section in [`configs/config.example.yaml`](configs/config.example.yaml).

- **Pluggable config store (`roaming_core.backend`):**
  - `yaml` (default): file reload on `SIGHUP` plus `fsnotify` (including Kubernetes ConfigMap symlink swaps).
  - `http`: roaming-core HTTP pull provider (ETag, backoff) driven by `reload:`.
  - `sql`: backends and IMSI-prefix routes stored as immutable revisions in PostgreSQL, MySQL or SQLite (DSN from an environment variable). Listeners, security, mode and peers stay in the bootstrap file; an empty database is seeded from it. The SQL store carries IMSI-prefix routes only (APN-qualified routes need `yaml` or `http`).
  - Every backend is atomic and fail-closed: an invalid document never replaces the last-known-good config, and the failure is counted in `roaming_config_reload_errors_total`.
- **Web Config GUI (`roaming_core.web_gui`):** mounted on the admin listener (default `/config`) with static-token or OIDC authentication, viewer/operator/admin roles, CSRF protection and an audit log (`GET /config/api/v1/audit`, admin only). Apply is validate → diff → persist → atomic swap. The GUI is writable with the `sql` backend and a read-only view for `yaml`/`http`. Secrets are read from environment variables, never from YAML. Keep the admin listener on a management network.
- **Dry-run route simulator:** `POST /config/api/v1/gtp/simulate` with `{"imsi": "...", "apn": "...", "source": "<peer ip>"}` runs the same checks as Create Session handling (peer allowlist, IMSI validation, PLMN allowlist, longest-prefix IMSI + APN route lookup, effective mode) against the active config and returns the outcome, the selected route and every candidate route. It never touches live sessions. The roaming-core simulator is also available at `/config/api/v1/simulate`.
- **Logging and metrics:** logs go through roaming-core's PII-masking `log/slog` handler (IMSIs, MSISDNs, DSNs and credentials are masked; level via `roaming_core.log_level`). `/metrics` serves the existing `gtp_*` series plus the shared `roaming_*` families (config reloads, peer up, routing lookups, security and rate-limit drops, peer restarts) with bounded, PII-free labels.
- **Monitoring pack:** Grafana dashboards, Prometheus scrape config and Alertmanager rules live in [`deploy/monitoring`](deploy/monitoring).
- **Conformance:** `internal/rcore` and `internal/metrics` run roaming-core's `pkg/testkit` checks (reload atomicity, fail-closed reload, PII log masking, suite metrics exposed and PII-free).

Changes to the `roaming_core:` section itself (backend, GUI, auth) require a restart.

## Roadmap & Plan

See [`docs/PLAN.md`](docs/PLAN.md) for the v0.1 architecture, design decisions, and live milestone tracker.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
