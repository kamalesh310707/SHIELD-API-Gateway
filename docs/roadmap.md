# Roadmap

## Phases 0–6 ✅ (v0.7.0)
Foundation → Proxy → Resilience → Security → Observability → Hardening → Product Features

## Industry Product Upgrade ✅ (v1.0.0)
- Protected admin APIs & dashboard API-key / JWT UX
- Shared Redis circuit breakers & rate limiting
- Connection pooling & granular timeout budgets
- JWT / OIDC authentication middleware
- mTLS upstream/client TLS configuration
- Richer WAF (CIDR IP allow/deny lists, JSON body parsing, custom regex rules)
- Structured audit log (`GET /admin/audit`)
- W3C `traceparent` / OpenTelemetry distributed tracing
- Kubernetes service discovery (Endpoints API)
- Production Helm chart (Ingress, HPA, PDB, NetworkPolicy, ServiceAccount)
- CI/CD (GitHub Actions lint, tests, multi-arch Docker + SBOM release)
- Load & chaos test suite + operational runbooks
