# Monitoring

English documentation.

`doh-to-dns` exposes Prometheus metrics when `metrics.enable=true` on `metrics.address:metrics.ports` (default `0.0.0.0:4000`), path `/metrics`. `metrics.label` is exported as a global Prometheus label `app` and is also used by the Loki/Promtail compose as `app`.

`metrics.loki_support` defaults to `true`. When metrics are enabled, the app emits one structured JSON object per log line, which is suitable for Loki/Promtail. No source IP is stored, logged, or exposed.

## Prometheus

```bash
prometheus --config.file=./monitoring/prometheus.yml
```

`monitoring/prometheus.yml` scrapes `doh-to-dns:4000/metrics`. Adjust target for host (`127.0.0.1:4000`). Firewall/ACL port 4000. No secrets in metrics.

## Loki / Promtail

`monitoring/loki-config.yml` configures local Loki storage/retention. `monitoring/promtail-config.yml` scrapes Docker container logs via the Docker socket and pushes to `http://loki:3100/loki/api/v1/push`.

Promtail keeps containers labeled `loki.enable=true` and maps `loki.label` to the Loki label `app`. The default label is `default`, matching `metrics.label`.

## Grafana dashboard

`monitoring/grafana/doh-to-dns-dashboard.json`. Provisioned by `monitoring/grafana/provisioning/datasources/prometheus.yml` and `monitoring/grafana/provisioning/dashboards/doh-to-dns.yml`. Grafana gets both Prometheus and Loki datasources.

Total requests per minute:

```promql
sum(increase(doh_to_dns_requests_total[1m]))
```

Requests per minute rate:

```promql
sum(rate(doh_to_dns_requests_total[1m])) * 60
```

## Docker compose

```bash
docker compose -f monitoring/docker-compose.metrics.yml up --build
```

Starts app + Prometheus `:9090` + Loki `:3100` + Promtail + Grafana `:3000`. App metrics `:4000`. Set `GF_SECURITY_ADMIN_PASSWORD` for Grafana.

If you change `metrics.label`, also change the `doh-to-dns` container label `loki.label` in `monitoring/docker-compose.metrics.yml` so Prometheus and Loki use the same `app` value.
