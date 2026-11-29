# S.H.I.E.L.D Operations & Scaling Runbook

## 1. Horizontal Scaling (Multi-Instance HA)

When running multiple replicas of S.H.I.E.L.D behind a Kubernetes Service or Load Balancer:

1. **Enable Redis Shared State**:
   Set `SHIELD_REDIS_URL=redis://redis:6379/0` so both rate limiting (`RedisRateLimiter`) and circuit breakers (`RedisCircuitBreaker`) share state across all gateway replicas.
2. **Stateless vs Sticky**:
   S.H.I.E.L.D is stateless at the HTTP layer when `SHIELD_REDIS_URL` is configured. Sticky sessions are **not** required.
3. **Autoscaling**:
   Helm chart enables `HorizontalPodAutoscaler` (`minReplicas: 2`, `maxReplicas: 10`, target CPU `75%`) and `PodDisruptionBudget` (`minAvailable: 1`).

## 2. Incident Response

### Circuit Breaker Stuck `OPEN`
1. Inspect circuit state: `GET /circuits` or check Prometheus `shield_circuit_state`.
2. Verify upstream health and latency.
3. Once upstream recovers, wait `SHIELD_CB_RECOVERY_TIMEOUT` (default `10s`) for automatic `HALF_OPEN` probe, or force reset via:
   `POST /admin/circuits/reset` (with `X-API-Key` or `Authorization: Bearer`).

### Rate-Limit Spike (429s)
1. Check `shield_rate_limit_throttled_total` and `GET /admin/audit?category=security`.
2. Temporarily adjust limit without restart:
   `POST /admin/rate_limit` with `{"max_tps": 2500}`.

### WAF False Positives
1. Inspect `GET /admin/audit?category=security` for the triggered `rule`.
2. Update custom rules or IP allowlists via `POST /admin/waf/rules`.

## 3. Benchmarks & Load Testing

Run the built-in load & chaos verification suite:

```bash
PYTHONPATH=src pytest tests/load/test_load_and_chaos.py -v -s
```
