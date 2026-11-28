# doh-to-dns

**Read-only plain DNS → encrypted modern DNS bridge, in Rust.**

`doh-to-dns` lets old devices speak classic DNS over **UDP + TCP port 53** (or a custom port), while forwarding queries to encrypted upstreams. It supports **all DNS resource records**, **reverse DNS**, **unknown RRs**, **custom local records**, **DoH HTTP/2 + DoH3 HTTP/3 + DoT + DoQ**, **multiple upstreams with concurrent fanout + majority/quorum**, **strict encrypted fallback**, **fresh-only SQLite caching**, **TTL-aware cron refresh/archive/idle deletion**, **SQLite query logging without source IP**, and **Prometheus metrics on port 4000 `/metrics`**.

> **Privacy:** this application **must not record source IPs of DNS requesters**. No `client_ip`, `source_ip`, `remote_addr`, `peer_ip`, or source address is stored in SQLite, logs, or metrics. The network source address is used transiently only to send a reply; it is never logged. It is not forwarded to upstreams. EDNS Client Subnet source-IP options are removed by default. Only the **query requested** is recorded.

> **Read-only:** classic DNS has no write operation here. `RFC2136 UPDATE`, `NOTIFY`, `AXFR`, `IXFR`, TSIG update, SIG(0) update, and authoritative zone writes are refused. Custom DNS is **static from `config.yml`**, not dynamic update via port 53. The app itself writes query logs/cache to SQLite; clients cannot modify DNS data.

## Features

- **Rust**, `tokio`, no garbage collector, no unsafe application code.
- **Read-only listener:** UDP + TCP; custom address/port; default `0.0.0.0:53`; bounded concurrency; max message size; timeouts; no source-IP logging.
- **All records:** A, AAAA, CNAME, NS, SOA, PTR, MX, TXT, SRV, NAPTR, CAA, TLSA, SSHFP, SVCB/HTTPS, DNSSEC records, ANY, unknown `TYPE###`, etc. Nothing filters to A-only.
- **Reverse DNS:** PTR queries for `*.in-addr.arpa` and `*.ip6.arpa`; explicit and synthesized reverse records.
- **Custom DNS like dnsmasq, read-only:** static RFC1035 master-format records, raw wire RR, unknown RR, local-only zones, upstream override, **local answers can work while upstreams are down**. No dynamic port-53 modifications.
- **Strict encrypted upstream:** no silent downgrade; no plain-DNS fallback in strict mode. `strict_doh_only` option for DoH-only mode.
- **Upstream protocols:** `https` = **DoH HTTP/2**, `h3` = **DoH3 HTTP/3**, `tls` = **DoT**, `quic` = **DoQ**.
- **DoH RFC 8484:** `application/dns-message`, `Accept`, `POST`, optional `GET` for `https`, DNS ID 0, HTTPS, HTTP/2, HTTP/3, custom per-upstream headers, `headers_from_env`, host/IP/SNI/path, bootstrap IP, custom CA, optional mTLS, timeout.
- **Multiple upstreams + strict fallback:** ordered primary list; `mode=fanout` or `failover`; `fanout=3`; `min_success=1`; **majority/quorum**; all-N-failed → fallback list; conflict → fallback; no working upstream → `SERVFAIL`.
- **Correct DNS failures:** valid `NXDOMAIN`/NODATA is not upstream-down; upstream timeout/TLS/HTTP/wire error is not `NXDOMAIN`; non-local no-fresh-cache + no upstream → `SERVFAIL`.
- **Fresh cache only:** no serve-stale; no expired cache fallback. Optional `serve_stale` is currently **not** used to serve stale data.
- **TTL-aware cache:** per-record TTL; countdown; `min_ttl`, `max_ttl`; no cache `TTL=0`; optional negative caching; effective expiry = earliest record expiry.
- **Cron:** `tokio-cron-scheduler`, seconds-first 6-field expressions; refresh hot before expiry; cold archive; idle delete; log purge; max cache entries; scheduler metrics.
- **Hot/cold:** `hot_threshold=3`, `hot_window_seconds=300`, `refresh_window_seconds=30`, `idle_delete_seconds=180`. Hot → proactive refresh before TTL; cold → not refreshed, `status=archived`; idle **>3 minutes** deleted.
- **SQLite:** `rusqlite bundled`, WAL, `foreign_keys`, `busy_timeout`, `synchronous=NORMAL`, single-writer style, batching/async, bounded cache, retention; **no source IP**.
- **Prometheus + Loki + Grafana:** `metrics.enable`, `metrics.label`, `metrics.ports`, port **4000**, `/metrics`, `monitoring/`, `monitoring/grafana/doh-to-dns-dashboard.json`.
- **Lean build:** `CGO` not needed, static musl possible, scratch/distroless, `Cargo.lock`, `opt-level=z`, `lto=fat`, `codegen-units=1`, `strip=symbols`, `panic=abort`, minimal features. Super-lightweight must be measured; no RAM number is promised.
- **Docker + host:** single binary; host `CAP_NET_BIND_SERVICE`; container `cap_add`; `/data`, `/certs`, read-only config, `no-new-privileges`, memory limits, `SIGTERM`; CA certs; no source-IP logs.
- **Complete English docs.**

## Non-goals

- Not a full recursive resolver replacement; upstream should be recursive.
- Not authoritative dynamic DNS; no port-53 zone modifications.
- Not plain-DNS upstream in strict encrypted mode.
- No DoT/DoH/DoQ listener in this initial version; only read-only classic DNS listener. Modern encrypted **upstreams** are supported.
- No HTTP/1.1 DoH in final selected mode; DoH HTTP/2 + HTTP/3.
- No DNSSEC signing/validation by default; DNSSEC records are passed through. No source-IP persistence.

## Requirements

- Rust **1.88+** (tested with current stable).
- CA certificates for HTTPS/DoT/DoQ upstreams; mTLS certs optional.
- Outbound access from host/container to encrypted upstreams.
- **Bootstrap:** upstream hostname must not depend on this app. Use `bootstrap_ips` or `ip`, or provide system resolver.
- SQLite writable `/data` or configured `cache.sqlite_path`.
- Port **53** needs root or `CAP_NET_BIND_SERVICE`; or use custom `port`.
- Optional `dig`, `kdig`, `nsupdate`, `curl`, Prometheus/Grafana for testing.

## Build

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked
```

Release profile in `Cargo.toml`:

```toml
[profile.release]
opt-level = "z"
lto = "fat"
codegen-units = 1
panic = "abort"
strip = "symbols"
debug = false
```

## Run on host

```bash
cargo run --release -- --config ./config.yml
# or
./target/release/doh-to-dns --config /etc/doh-to-dns/config.yml
./target/release/doh-to-dns --config /etc/doh-to-dns/config.yml --validate-config
```

Configure `cache.sqlite_path`, `listeners.address`, `listeners.ports`, `metrics.*`, and upstreams. `--healthcheck` exists for simple packaging.

**Port 53 on non-root host:**

```bash
sudo setcap 'cap_net_bind_service=+ep' ./target/release/doh-to-dns
# systemd: CapabilityBoundingSet=CAP_NET_BIND_SERVICE / AmbientCapabilities=CAP_NET_BIND_SERVICE
```

**Conflicts:** `systemd-resolved`, `dnsmasq`, `avahi`, or another DNS server on 53 must be stopped or bound elsewhere. Use custom `port` for testing.

**Smoke test:**

```bash
dig @127.0.0.1 -p 53 google.com A
dig @127.0.0.1 -p 53 google.com AAAA
dig @127.0.0.1 -p 53 google.com MX
dig @127.0.0.1 -p 53 google.com TXT
dig @127.0.0.1 -p 53 8.8.8.8 +tcp       # PTR reverse; or dig -x 8.8.8.8
dig @127.0.0.1 -p 53 google.com ANY
dig @127.0.0.1 -p 53 example.com AXFR    # REFUSED
kdig @127.0.0.1 -p 53 google.com A
curl -fsS http://127.0.0.1:4000/metrics
```

## `.yml` configuration

See **`config.yml`** for a full working example. `yaml_serde`, strict types. Environment secrets via `headers_from_env`. No secrets in logs.

```yaml
app:
  workdir: /data
  log_format: json
  log_level: info

listeners:
  transports: [udp, tcp]
  address: 0.0.0.0
  ports: 53                 # or [53, 8053]
  max_concurrent: 256
  udp_buffer_bytes: 1232

upstream:
  strict_encrypted: true
  strict_doh_only: false
  allowed_protocols: [https, h3, tls, quic]
  allow_plain_dns: false
  no_silent_downgrade: true
  no_source_ip_forwarding: true
  mode: fanout
  fanout: 3
  min_success: 1
  agreement: majority
  quorum: majority
  fallback_on_conflict: true
  fallback_enabled: true
  request_timeout_seconds: 3
  connect_timeout_seconds: 2
  retries: 1
  request_dns_id_zero: true
  primary:
    - name: cloudflare-doh
      protocol: https
      url: https://cloudflare-dns.com/dns-query
      host: cloudflare-dns.com
      port: 443
      ip: 1.1.1.1
      bootstrap_ips: [1.1.1.1, 1.0.0.1]
      server_name: cloudflare-dns.com
      host_override: cloudflare-dns.com
      path: /dns-query
      method: POST
      ca_cert_file: /certs/upstream-ca.pem
      cert_file: /certs/client.crt
      key_file: /certs/client.key
      insecure_skip_verify: false
      min_tls_version: "1.2"
      headers:
        Accept: application/dns-message
      headers_from_env:
        X-API-Key: UPSTREAM_TOKEN
    - name: google-doh3
      protocol: h3
      url: https://dns.google/dns-query
      server_name: dns.google
      bootstrap_ips: [8.8.8.8, 8.8.4.4]
    - name: quad9-dot
      protocol: tls
      host: dns.quad9.net
      port: 853
      server_name: dns.quad9.net
      bootstrap_ips: [9.9.9.9]
    - name: quad9-doq
      protocol: quic
      host: dns.quad9.net
      port: 853
      server_name: dns.quad9.net
      bootstrap_ips: [9.9.9.9]
  fallback:
    - name: fallback-doh
      protocol: https
      url: https://dns.example.net/dns-query
      server_name: dns.example.net
```

### Protocol notes

- `https`: DoH **HTTP/2**, `application/dns-message`, POST + optional GET, custom headers.
- `h3`: DoH3 **HTTP/3**, `application/dns-message`, POST, custom headers, optional `disable_grease`.
- `tls`: DoT, TLS SNI + verification, no HTTP.
- `quic`: DoQ, QUIC + TLS, no HTTP. DoQ ≠ DoH3.
- No plain `udp`/`tcp` upstream in strict encrypted mode.
- `strict_doh_only: true` restricts to `https` + `h3`.
- `no_silent_downgrade: true`; `allow_plain_dns` ignored in strict mode.
- `no_source_ip_forwarding`: no source IP + no ECS source IP; never logged.
- `host`, `url`, `ip`, `port`, `server_name`, `host_override`, `bootstrap_ips`, `path`, `ca_cert`, `ca_cert_file`, `cert_file`, `key_file`, `min_tls_version`, `insecure_skip_verify`, `headers`, `headers_from_env`.
- `Content-Type: application/dns-message` is set for POST; `Accept: application/dns-message`; don't put secrets in files.
- `GET` DoH uses base64url no padding `?dns=...` for `https`. `POST` is recommended.

### Fanout + majority + fallback semantic

1. Incoming DNS query on read-only listener.
2. Static custom local record? answer offline.
3. Fresh cache hit? answer without contacting upstream.
4. Otherwise `N = min(fanout, number_of_available_primary_upstreams)`.
5. `mode=fanout`: send same query concurrently to N primary upstreams.
6. `mode=failover`: sequential first success, then next.
7. Filter failures; `min_success`.
8. `agreement=majority`: require quorum `(N/2)+1` canonical matching responses. Canonical compare ignores DNS ID, ordering noise, transport, TTL drift; compares RCODE/question/RRs. `first_success` optional; strict matching policy should be reviewed.
9. **One down of N is OK if remaining matching successes satisfy quorum.**
10. **All N primary fail** → separate fallback list.
11. **Conflict/no quorum** → fallback if `fallback_on_conflict`.
12. Fallback uses strict encrypted protocols; same fanout/majority in separate group.
13. **No working fallback / no majority / both configured servers inaccessible** → `SERVFAIL`, no answer, `upstream_down` log. **Not NXDOMAIN.**
14. **Only 2 configured → N=2.** `fanout` is capped by configured upstreams.
15. **Fresh cache** can answer; no stale. `serve_stale=false`. Upstream-down event logged.
16. **NXDOMAIN** valid upstream response counts as successful DNS, separate from upstream failure. **NODATA** too. **SERVFAIL/REFUSED/FORMERR/NOTIMP/timeout/TLS/HTTP/wire** not successful.
17. No source IP is stored or forwarded. No query is made to itself.

## Custom DNS (read-only, all records)

`custom_dns.enabled=true`. Static records only. `override_upstream=true`. `local_only_zones`. `default_ttl_seconds`. **Local custom records can answer while all upstreams are down.** Non-local names still require fresh cache/upstream. No dynamic update from port 53. No source IP. **DNSSEC caveat:** local overrides on signed zones can invalidate DNSSEC; no local DNSSEC signing.

```yaml
custom_dns:
  enabled: true
  override_upstream: true
  local_only_zones: [home.arpa, internal]
  default_ttl_seconds: 300
  records:
    # RFC1035 master format:
    - rr: "router.home.arpa. 300 IN A 192.168.1.1"
    - rr: "router.home.arpa. 300 IN AAAA fd00::1"
    - rr: "1.1.168.192.in-addr.arpa. 300 IN PTR router.home.arpa."
    - rr: "example.local. 300 IN TXT \"v=spf1 -all\""
    - rr: "example.local. 300 IN MX 10 mail.example.local."
    - rr: "_sip._tcp.example.local. 300 IN SRV 10 5 5060 sipserver.example.local."
    - rr: "example.local. 300 IN CAA 0 issue \"letsencrypt.org\""
    # Convenience fields:
    - name: router.home.arpa.
      class: IN
      type: A
      rdata: 192.168.1.1
      ttl: 300
    # Unknown / raw RR:
    - name: example.local.
      type: TYPE65400
      rr_type: 65400
      rdata_hex: deadbeef
    - raw_rr_hex: "010065..."   # full raw wire RR hex
```

Reverse `PTR`, IPv4 `in-addr.arpa`, IPv6 `ip6.arpa`, unknown RR, and all known RRs are supported. `raw_rr_hex`, `rdata_hex`. No `nsupdate`/port-53 writes.

## Cache + SQLite + cron

`cache.sqlite_path`. No source IP. SQLite WAL. `PRAGMA foreign_keys=ON`, `busy_timeout`, `synchronous=NORMAL`, `cache_size`. Single-writer style. `max_cache_entries`. `query_log_retention_seconds`, `upstream_log_retention_seconds`.

```sql
CREATE TABLE queries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  listener TEXT NOT NULL,
  transport TEXT NOT NULL,
  qname TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  qtype_name TEXT,
  qclass INTEGER NOT NULL,
  cache_key TEXT NOT NULL,
  rcode INTEGER,
  served_from TEXT,
  upstream TEXT,
  latency_ms INTEGER
);

CREATE TABLE cache (
  cache_key TEXT PRIMARY KEY,
  qname TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  qclass INTEGER NOT NULL,
  rcode INTEGER NOT NULL,
  raw_answer BLOB,
  answer_fingerprint TEXT,
  fetched_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  last_query_at_ms INTEGER NOT NULL,
  query_count INTEGER NOT NULL DEFAULT 0,
  hot_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  source_upstream TEXT,
  ttl_min_seconds INTEGER,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE cache_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cache_key TEXT NOT NULL REFERENCES cache(cache_key) ON DELETE CASCADE,
  section TEXT NOT NULL,
  rr_name TEXT NOT NULL,
  rr_type INTEGER NOT NULL,
  rr_class INTEGER NOT NULL,
  ttl_seconds INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  rdata TEXT,
  rr_wire BLOB,
  fetched_at_ms INTEGER NOT NULL
);

CREATE TABLE upstream_answers (...);
CREATE TABLE upstream_events (...);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
```

No `client_ip`, `source_ip`, `remote_addr`, `peer_ip`, or other source-IP field. `listener` is listener name/protocol. `upstream` is upstream name. `transport` is `udp`/`tcp`. `qname/qtype/qclass/rcode/latency` only.

### Cache key + TTL

`cache_key=qname|qtype|qclass` normalized lowercase + trailing dot; relevant EDNS/DNSSEC/policy should be considered. Per-record `cache_records.expires_at_ms`. `effective_expires_at=MIN(...)`. `fetched_at`, `last_query_at`, `query_count`, `hot_count`, `status=active|archived`. TTL countdown. `TTL=0` not proactively cached. RFC2308 negative caching when SOA available. Fresh cache only.

### Cron

```yaml
cache:
  refresh_window_seconds: 30
  hot_window_seconds: 300
  hot_threshold: 3
  idle_delete_seconds: 180
  cron:
    refresh_schedule: "*/5 * * * * *"   # seconds first
    cleanup_schedule: "0 * * * * *"
    log_purge_schedule: "0 0 * * * *"
    health_schedule: "0 * * * * *"
```

`tokio-cron-scheduler` uses **6-field seconds-first**.

- `refresh_job`: `expires_at-now <= refresh_window_seconds`; query recent count in `hot_window_seconds`.
- **Hot** `count >= hot_threshold`: re-query upstream concurrently + majority + atomic swap before expiry; keep serving fresh cache.
- **Cold**: no proactive refresh; `status=archived`; fresh cache still answers; expired uses on-demand upstream; no serve-stale.
- `cleanup_job`: `last_query_at < now-idle_delete_seconds` → delete; **idle >3min default**; cascade; max entries.
- `log_purge`: retention.
- `upstream_health`: scheduler liveness; actual upstream health from requests.
- Metrics for runs/errors/duration. No source IP.

## Prometheus metrics + Grafana

```yaml
metrics:
  enable: true
  label: default              # global `app` label for Prometheus and Loki
  address: 0.0.0.0
  ports: 4000                 # or [4000, 4001]
  format: prometheus
  include_process_metrics: true
  loki_support: true          # default true; JSON logs for Loki when metrics.enable=true
```

`metrics.enable=false` → no collection and no HTTP listener. `metrics.enable=true` → `/metrics` is served on every configured port and `metrics.label` is exported as the global `app` label. `loki_support` defaults to `true`; with metrics enabled it emits one structured JSON object per log line for Loki/Promtail. It never logs source IPs. No qname labels by default. No secrets. Firewall/ACL recommended.

```bash
curl -fsS http://127.0.0.1:4000/metrics
```

### Core metric names

- `doh_to_dns_requests_total` counter; labels `listener`, `transport`, `qtype`, `qclass`, `rcode`, `served_from`; **no source IP/qname**.
- `doh_to_dns_request_duration_seconds` histogram.
- `doh_to_dns_requests_in_flight`.
- `doh_to_dns_queries_logged_total`, `doh_to_dns_query_log_errors_total`, `doh_to_dns_sqlite_errors_total`, `doh_to_dns_query_log_dropped_total`, `doh_to_dns_sqlite_queue_depth`.
- `doh_to_dns_cache_hits_total`, `doh_to_dns_cache_misses_total`, `doh_to_dns_cache_local_total`, `doh_to_dns_cache_entries`, `doh_to_dns_cache_active`, `doh_to_dns_cache_archived`, `doh_to_dns_cache_deleted_total`, `doh_to_dns_cache_refresh_total`, `doh_to_dns_cache_refresh_failures_total`, `doh_to_dns_cache_ttl_seconds`, `doh_to_dns_cache_idle_seconds`.
- `doh_to_dns_upstream_requests_total`, `doh_to_dns_upstream_duration_seconds`, `doh_to_dns_upstream_down_total`, `doh_to_dns_upstream_fallback_total`, `doh_to_dns_upstream_conflict_total`, `doh_to_dns_upstream_quorum_total`, `doh_to_dns_fanout_total`, `doh_to_dns_fanout_success_total`, `doh_to_dns_fanout_failed_total`, `doh_to_dns_min_success_total`.
- `doh_to_dns_cron_runs_total`, `doh_to_dns_cron_duration_seconds`, `doh_to_dns_cron_errors_total`, `doh_to_dns_cron_last_run_timestamp_seconds`.
- `doh_to_dns_sqlite_writes_total`, `doh_to_dns_sqlite_errors_total`, `doh_to_dns_sqlite_queue_depth`.
- `process_resident_memory_bytes`, `process_cpu_seconds_total`, `process_threads`, `process_open_fds`, `process_start_time_seconds`, `process_virtual_memory_bytes`.

**Current implementation emits a core subset**; not every listed optional metric is guaranteed. Do not rely on non-emitted names. No source IP.

### Grafana PromQL

```promql
# total requests in last 1m
sum(increase(doh_to_dns_requests_total[1m]))

# requests per second; multiply for per-minute rate
sum(rate(doh_to_dns_requests_total[1m]))

# total requests per minute
sum(rate(doh_to_dns_requests_total[1m])) * 60

# per minute by transport
sum by (transport) (rate(doh_to_dns_requests_total[1m])) * 60

# per minute by query type
sum by (qtype) (rate(doh_to_dns_requests_total[1m])) * 60

# per minute by rcode
sum by (rcode) (rate(doh_to_dns_requests_total[1m])) * 60

# cache hit ratio
sum(rate(doh_to_dns_cache_hits_total[5m])) /
(sum(rate(doh_to_dns_cache_hits_total[5m])) + sum(rate(doh_to_dns_cache_misses_total[5m])))

# p95
histogram_quantile(0.95, sum by (le) (rate(doh_to_dns_request_duration_seconds_bucket[5m])))

# upstream down
sum by (upstream, protocol) (increase(doh_to_dns_upstream_down_total[5m]))
```

### `monitoring/`

```text
monitoring/
  README.md
  prometheus.yml
  docker-compose.metrics.yml
  grafana/doh-to-dns-dashboard.json
  grafana/provisioning/datasources/prometheus.yml
  grafana/provisioning/dashboards/doh-to-dns.yml
```

`monitoring/prometheus.yml` scrape `doh-to-dns:4000`, `/metrics`. `monitoring/docker-compose.metrics.yml` starts Prometheus + Grafana + app; `monitoring/grafana/doh-to-dns-dashboard.json` dashboard. **All monitoring READMEs are English.**

```yaml
scrape_configs:
  - job_name: doh-to-dns
    metrics_path: /metrics
    scheme: http
    static_configs:
      - targets: ["doh-to-dns:4000"]
```

## Docker

### Multi-arch scratch/static image

The included `Dockerfile` is **multi-architecture**: `linux/amd64` + `linux/arm64`. It uses `rust:1-alpine` (lightweight Alpine/musl) + `scratch`. No hard-coded `x86_64` target. Rust has no CGO, but **C build support is included** because `rusqlite/bundled` and `ring` need a C toolchain at build time; runtime is static scratch. CA certificates are copied.

```dockerfile
FROM rust:1-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG TARGETVARIANT
WORKDIR /app
RUN apk add --no-cache ca-certificates clang gcc make cmake musl-dev perl pkgconf
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /app/target/release/doh-to-dns /doh-to-dns
COPY config.yml /etc/doh-to-dns/config.yml
COPY --from=builder --chown=65534:65534 /app/empty /data
VOLUME ["/data"]
EXPOSE 53/udp 53/tcp 4000
USER 65534:65534
ENTRYPOINT ["/doh-to-dns", "--config", "/etc/doh-to-dns/config.yml"]
```

Build with Buildx:

```bash
docker buildx create --name doh-to-dns-builder --use
docker buildx inspect --bootstrap
# If QEMU is not already installed on this host:
docker run --privileged --rm tonistiigi/binfmt --install all
docker buildx build --platform linux/amd64,linux/arm64 -t doh-to-dns:local .
# Push: docker buildx build --platform linux/amd64,linux/arm64 -t ... --push .
```

### GitHub Actions on `main`

`.github/workflows/docker.yml` runs on pushes to `main`, `v*` tags, and PRs. On `main` + tags, `linux/amd64` builds natively on `ubuntu-latest` and `linux/arm64` builds natively on `ubuntu-24.04-arm`; both are pushed by digest, then a manifest job publishes exactly two tags on `ghcr.io/ernestoyoofi/doh-to-dns`: `latest` and `sha-<commit>`. Pull with `docker pull ghcr.io/ernestoyoofi/doh-to-dns:latest`. PRs build both architectures without pushing. No source IP.

CI does not use QEMU: each architecture has its own native runner. Local multi-arch builds on a single host may still need QEMU/binfmt.

### Compose

```yaml
services:
  doh-to-dns:
    build: .
    restart: unless-stopped
    cap_add: ["NET_BIND_SERVICE"]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    tmpfs: ["/tmp"]
    ports:
      - "53:53/udp"
      - "53:53/tcp"
      - "4000:4000"
    volumes:
      - doh-data:/data
      - ./config.yml:/etc/doh-to-dns/config.yml:ro
      - ./certs:/certs:ro
    mem_limit: 128m
    # Container must reach encrypted upstreams. Do not point upstream at itself.
volumes:
  doh-data: {}
```

Port **53** inside container may need `NET_BIND_SERVICE`; or custom `listeners.ports`. **Metrics ports are bound only when `metrics.enable=true`.** CA certs; mTLS secrets; `/data` persistent. `SIGTERM`. No shell in scratch. No source IP.

### Run

```bash
docker compose up --build
docker run --cap-add=NET_BIND_SERVICE -p 53:53/udp -p 53:53/tcp -p 4000:4000 \
  -v "$PWD/config.yml:/etc/doh-to-dns/config.yml:ro" \
  -v "$PWD/data:/data" -v "$PWD/certs:/certs:ro" doh-to-dns
```

**Host + Docker must have outbound encrypted upstream access.** If DoH/DoT/DoQ/server target is dead: local custom/fresh cache may answer; otherwise `SERVFAIL`, no fake answer, `upstream_down` log. Nothing persisted about source IP.

## Security

- Read-only; no dynamic updates; no AXFR; no source-IP persistence/logging; no source-IP forwarding; no ECS source IP; no secrets; no self-upstream loop; strict encrypted; custom CA/mTLS; no silent downgrade; no stale; bounded queues; timeouts; max message; max concurrency; max cache; retention; no `insecure_skip_verify` unless explicit.
- Firewall `/metrics` port 4000; disable `metrics.enable`.
- Hickory DNS is memory-safe, but **not a guarantee against DoS**; rate limiting/sandboxing/upstream selection still matter.
- DNSSEC passthrough ≠ local DNSSEC validation/signing.

## Verification performed vs not

**Current repository state:** `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, config validation, and dashboard JSON validation pass. Live UDP/TCP checks with `dig` and `nslookup` covered local records, unknown RRs, `NXDOMAIN`, `REFUSED`, `NOTIMP`, reverse PTR, metrics, privacy checks, fanout/quorum, fallback, `SERVFAIL`, and cache TTL/cron behavior against real encrypted upstreams. Docker multi-arch builds are wired in CI but were not fully verified locally. **“Super-lightweight” is a design target; measure RSS, CPU, QPS, p95, binary/image size, SQLite size, and cold start in your environment.**

## License

Apache License 2.0. See [`LICENSE`](LICENSE).

## Multi-arch Docker note

`Dockerfile` supports `linux/amd64` + `linux/arm64`; `.github/workflows/docker.yml` builds both on `main`. C build tools are build-stage only; runtime is scratch. No source IP.
