# Architecture

## Overview

S.H.I.E.L.D is a modular, resilience-first API Gateway.

```
Client
  │
  ▼
┌─────────────────────────────────────────┐
│              S.H.I.E.L.D                │
│  ┌─────────┐  ┌──────────┐  ┌────────┐  │
│  │ Security│→ │Resilience│→ │ Proxy  │  │
│  │ Rate    │  │ Circuit  │  │  + LB  │  │
│  │ WAF     │  │ Retry    │  │        │  │
│  │ Size    │  │          │  │        │  │
│  └─────────┘  └──────────┘  └────┬───┘  │
│                                  │      │
│  Observability: logs, metrics,   │      │
│  correlation IDs, dashboard      │      │
└──────────────────────────────────┼──────┘
                                   ▼
                            Upstream services
```

## Request pipeline

1. **Correlation ID** – attach / propagate `X-Request-ID`
2. **Rate limit** – reject if over TPS (429)
3. **Body size** – reject if over limit (413)
4. **WAF** – reject malicious signatures (403)
5. **Circuit filter** – skip OPEN circuits
6. **Load balance** – choose upstream
7. **Retry** – on timeout / network error
8. **Metrics** – record outcome

## Packages

| Package | Responsibility |
|---------|----------------|
| `config` | Settings (env / .env), reload |
| `proxy` | Reverse proxy, LB, stats, admin API |
| `resilience` | Circuit breaker, retry |
| `security` | Rate limit, WAF |
| `observability` | Logging, Prometheus, correlation ID |
| `admin` | Reserved for future control-plane growth |

## Deployment

- Single process via Uvicorn (Docker)
- SIGTERM → lifespan shutdown hook (graceful drain by Uvicorn)
- Horizontal scale later via Redis (Phase 6)
