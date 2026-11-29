# Changelog

All notable changes to S.H.I.E.L.D are documented in this file.

## [1.0.0] - 2026-11-29 (Industry Product Release)

### Added
- **Admin API Hardening**: Enforced `require_admin` across all `/admin/*` endpoints when API keys or JWT auth are enabled; updated `/dashboard` with API key / JWT input and Audit Log viewer.
- **Connection Pooling & Timeout Budgets**: Replaced per-request HTTP clients with a shared `httpx.AsyncClient` pool (`SHIELD_HTTP_MAX_CONNECTIONS`, granular connect/read/write/pool timeouts) and clean lifespan shutdown.
- **Shared Redis Circuit Breakers**: Added `RedisCircuitBreaker` and `create_cb_registry` for multi-instance HA state sharing with fail-open fallback.
- **JWT / OIDC Authentication**: Added `JWTAuth` (`HS256` built-in + optional `PyJWT` for asymmetric algorithms) with `exp`, `nbf`, `iss`, and `aud` validation.
- **mTLS Support**: Added upstream CA/client-cert configuration (`SHIELD_UPSTREAM_CA_FILE`, `SHIELD_UPSTREAM_MTLS_CERT`, `SHIELD_UPSTREAM_MTLS_KEY`).
- **Richer WAF**: Added CIDR IP allow/deny lists, recursive JSON body inspection, custom substring/regex rules, and `/admin/waf/rules`.
- **Audit Logging**: Added `AuditLogger` recording security blocks and admin configuration changes, exposed via `GET /admin/audit`.
- **Distributed Tracing**: Added W3C `traceparent` / `X-Trace-Id` propagation and optional OpenTelemetry SDK integration.
- **Kubernetes Service Discovery**: Added `K8sServiceDiscovery` watching Kubernetes Endpoints API.
- **Production Helm Chart**: Added `Ingress`, `HorizontalPodAutoscaler`, `PodDisruptionBudget`, `NetworkPolicy`, and `ServiceAccount` templates.
- **CI/CD & Productization**: Added GitHub Actions CI (`ruff` + `pytest`), multi-arch Docker + SBOM release workflow, `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, and `docs/runbooks.md`.
- **Load & Chaos Tests**: Added sustained concurrent RPS benchmark and upstream failure injection / circuit-breaker chaos tests.

## [0.7.0] - Phases 0–6 Complete
- Reverse proxy, load balancing, circuit breaker, retry, rate limiting, signature WAF, API keys, Prometheus metrics, live dashboard, Docker Compose, and initial Helm chart.
