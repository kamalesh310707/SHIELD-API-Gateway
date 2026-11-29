# S.H.I.E.L.D

**Resilience-first API Gateway**

Lightweight, self-hosted gateway focused on reliability, security, and observability.

> Protect and intelligently route traffic to your services with strong defaults — without the complexity of heavy enterprise gateways.

**Current version:** 1.0.0 (Industry Product Release)

---

## Features

| Area | Capabilities |
|------|----------------|
| **Proxy** | Full reverse proxy (any method, path, headers, body) |
| **Load balancing** | least-connections, round-robin, random |
| **Resilience** | Shared Redis/in-memory circuit breaker, retry with exponential backoff + jitter, HTTP connection pooling |
| **Security** | Rate limiting (TPS), WAF (signatures, regex, JSON body parsing, CIDR IP allow/deny), body size limit, audit log |
| **Observability** | Prometheus `/metrics`, W3C `traceparent` / OpenTelemetry tracing, correlation IDs, live dashboard |
| **Ops** | Config reload, health/ready probes, graceful shutdown, K8s service discovery, runbooks |
| **Auth** | API keys (`X-API-Key` / Bearer), JWT / OIDC (`HS256`/RS256), upstream mTLS, protected admin APIs |
| **Scale** | Redis distributed rate limiting & circuit breakers; Production Helm chart (HPA, PDB, Ingress, NetworkPolicy) |

---

## Quick Start

```bash
docker compose up --build -d
```

| URL | Purpose |
|-----|---------|
| http://localhost:8081/dashboard | Control plane UI |
| http://localhost:8081/health | Health check |
| http://localhost:8081/stats | Live stats |
| http://localhost:8081/metrics | Prometheus metrics |
| http://localhost:8081/ | Proxy entry |

---

## Configuration

All settings use the `SHIELD_` prefix. See `.env.example`.

| Variable | Default | Description |
|----------|---------|-------------|
| `SHIELD_SERVICES` | demo trio | `name=url,name2=url2` |
| `SHIELD_LB_ALGORITHM` | least_connections | LB strategy |
| `SHIELD_MAX_TPS` | 1000 | Rate limit |
| `SHIELD_WAF_ENABLED` | true | Enable WAF |
| `SHIELD_MAX_BODY_SIZE` | 1048576 | Max body bytes |
| `SHIELD_API_KEYS` | (empty) | Comma-separated keys; empty = open |
| `SHIELD_REDIS_URL` | (none) | Redis URL for distributed rate limit |
| `SHIELD_BACKEND_TIMEOUT` | 5.0 | Upstream timeout |
| `SHIELD_CB_FAILURE_THRESHOLD` | 3 | Failures before OPEN |
| `SHIELD_CB_RECOVERY_TIMEOUT` | 10.0 | Seconds before HALF_OPEN |

Reload after env changes:

```bash
curl -X POST http://localhost:8081/admin/config/reload
```

---

## Admin API

| Method | Path | Description |
|--------|------|-------------|
| GET | `/admin/config` | Current config |
| POST | `/admin/config/reload` | Reload from env |
| POST | `/admin/lb` | `{"algorithm":"round_robin"}` |
| POST | `/admin/rate_limit` | `{"max_tps":500}` |
| POST | `/admin/waf` | `{"enabled":true}` |
| POST | `/admin/circuits/reset` | Reset breakers |
| GET | `/circuits` | Circuit states |
| GET | `/stats` | Full stats |

---

## Development

```bash
make install
make run          # local
make test         # unit + integration
make up           # docker
make logs
```

See [docs/development.md](docs/development.md) and [docs/architecture.md](docs/architecture.md).

---

## Roadmap

Phases 0–6 complete. Future: JWT/OIDC, shared CB state, service discovery, plugins.

---

## License

MIT
