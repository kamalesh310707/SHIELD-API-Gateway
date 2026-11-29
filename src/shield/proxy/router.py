"""
Reverse proxy core for S.H.I.E.L.D.
Integrates: scoped API key & JWT/JWKS auth, non-blocking per-key rate limiting,
WAF, request size limits, audit logging, distributed tracing, path-prefix routing,
active health checks, async circuit breakers, retry, connection pooling,
streaming responses, and shared Redis control-plane sync.
"""

import time
from urllib.parse import urljoin

import httpx
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from shield.config import get_settings, reload_settings
from shield.observability.logging import get_logger
from shield.observability.metrics import (
    ACTIVE_CONNECTIONS,
    CIRCUIT_STATE,
    RATE_LIMIT_THROTTLED,
    REQUEST_LATENCY,
    REQUESTS_TOTAL,
    UPSTREAM_REQUESTS,
    WAF_BLOCKED,
)
from shield.observability.tracing import Tracer
from shield.proxy.discovery import K8sServiceDiscovery
from shield.proxy.health_checker import ActiveHealthChecker
from shield.proxy.load_balancer import LoadBalancer
from shield.proxy.routes import RouteTable
from shield.proxy.state import proxy_state
from shield.proxy.state_sync import ControlPlaneSync, create_control_plane_sync
from shield.resilience.circuit_breaker import (
    CircuitBreakerRegistry,
    State,
    create_cb_registry,
)
from shield.resilience.retry import retry_async
from shield.security.audit import AuditLogger
from shield.security.auth import APIKeyAuth
from shield.security.jwt_auth import JWTAuth
from shield.security.rate_limit import create_rate_limiter
from shield.security.waf import WAF

logger = get_logger("shield.proxy")

router = APIRouter()

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}

_STATE_TO_NUM = {
    State.CLOSED: 0,
    State.HALF_OPEN: 1,
    State.OPEN: 2,
}

_lb: LoadBalancer | None = None
_cb_registry: CircuitBreakerRegistry | None = None
_rate_limiter = None
_waf: WAF | None = None
_auth: APIKeyAuth | None = None
_jwt_auth: JWTAuth | None = None
_audit: AuditLogger | None = None
_tracer: Tracer | None = None
_http_client: httpx.AsyncClient | None = None
_discovery: K8sServiceDiscovery | None = None
_route_table: RouteTable | None = None
_health_checker: ActiveHealthChecker | None = None
_cp_sync: ControlPlaneSync | None = None


def get_lb() -> LoadBalancer:
    global _lb
    if _lb is None:
        _lb = LoadBalancer(algorithm=get_settings().lb_algorithm)
    return _lb


def get_cb_registry() -> CircuitBreakerRegistry:
    global _cb_registry
    if _cb_registry is None:
        s = get_settings()
        _cb_registry = create_cb_registry(
            failure_threshold=s.cb_failure_threshold,
            recovery_timeout=s.cb_recovery_timeout,
            redis_url=s.redis_url,
        )
    return _cb_registry


def get_rate_limiter():
    global _rate_limiter
    if _rate_limiter is None:
        s = get_settings()
        _rate_limiter = create_rate_limiter(s.max_tps, redis_url=s.redis_url)
    return _rate_limiter


def get_auth() -> APIKeyAuth:
    global _auth
    if _auth is None:
        s = get_settings()
        _auth = APIKeyAuth(keys=s.get_api_keys())
    return _auth


def get_jwt_auth() -> JWTAuth:
    global _jwt_auth
    if _jwt_auth is None:
        s = get_settings()
        _jwt_auth = JWTAuth(
            enabled=s.jwt_enabled,
            secret=s.jwt_secret,
            issuer=s.jwt_issuer,
            audience=s.jwt_audience,
            algorithms=s.get_list(s.jwt_algorithms) or ["HS256"],
            jwks_url=s.jwt_jwks_url,
            jwks_ttl=s.jwt_jwks_ttl,
        )
    return _jwt_auth


def get_waf() -> WAF:
    global _waf
    if _waf is None:
        s = get_settings()
        _waf = WAF(
            enabled=s.waf_enabled,
            custom_rules=s.get_list(s.waf_custom_rules),
            ip_allowlist=s.get_list(s.waf_ip_allowlist),
            ip_denylist=s.get_list(s.waf_ip_denylist),
        )
    return _waf


def get_audit() -> AuditLogger:
    global _audit
    if _audit is None:
        s = get_settings()
        _audit = AuditLogger(enabled=s.audit_enabled, max_events=s.audit_max_events)
    return _audit


def get_tracer() -> Tracer:
    global _tracer
    if _tracer is None:
        s = get_settings()
        _tracer = Tracer(service_name=s.otel_service_name, enabled=s.tracing_enabled)
    return _tracer


def get_route_table() -> RouteTable:
    global _route_table
    if _route_table is None:
        _route_table = RouteTable(get_settings().routes)
    return _route_table


def get_discovery() -> K8sServiceDiscovery | None:
    global _discovery
    s = get_settings()
    if _discovery is None and s.discovery_enabled:
        _discovery = K8sServiceDiscovery(
            namespace=s.discovery_namespace,
            services=s.get_list(s.discovery_services),
            port=s.discovery_port,
            scheme=s.discovery_scheme,
            poll_interval=s.discovery_poll_interval,
        )
    return _discovery


def _effective_services() -> dict[str, str]:
    services = get_settings().get_services()
    disc = get_discovery()
    if disc and disc.targets:
        services = {**services, **disc.targets}
    return services


def get_health_checker() -> ActiveHealthChecker:
    global _health_checker
    if _health_checker is None:
        s = get_settings()
        _health_checker = ActiveHealthChecker(
            services_fn=_effective_services,
            path=s.health_check_path,
            interval=s.health_check_interval,
            timeout=s.health_check_timeout,
        )
    return _health_checker


def get_cp_sync() -> ControlPlaneSync:
    global _cp_sync
    if _cp_sync is None:
        _cp_sync = create_control_plane_sync(get_settings().redis_url)
    return _cp_sync


def get_http_client() -> httpx.AsyncClient:
    """Shared async HTTP connection pool with timeout budgets & optional mTLS."""
    global _http_client
    if _http_client is None or _http_client.is_closed:
        s = get_settings()
        timeout = httpx.Timeout(
            timeout=s.backend_timeout,
            connect=s.backend_connect_timeout,
            read=s.backend_read_timeout,
            write=s.backend_write_timeout,
            pool=s.backend_pool_timeout,
        )
        limits = httpx.Limits(
            max_connections=s.http_max_connections,
            max_keepalive_connections=s.http_max_keepalive_connections,
        )
        verify: str | bool = s.upstream_ca_file if s.upstream_ca_file else True
        cert = None
        if s.upstream_mtls_cert and s.upstream_mtls_key:
            cert = (s.upstream_mtls_cert, s.upstream_mtls_key)
        _http_client = httpx.AsyncClient(
            timeout=timeout,
            limits=limits,
            verify=verify,
            cert=cert,
            follow_redirects=False,
        )
    return _http_client


async def close_http_client() -> None:
    global _http_client
    if _http_client is not None and not _http_client.is_closed:
        await _http_client.aclose()
        _http_client = None


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""


def _correlation_id(request: Request) -> str:
    return getattr(request.state, "correlation_id", "") or request.headers.get("x-request-id", "")


def _rate_limit_key(request: Request, path: str, mode: str, client_ip: str) -> str:
    if mode == "ip":
        return f"ip:{client_ip or 'unknown'}"
    if mode == "key":
        k = get_auth().extract_key(request) or client_ip or "anon"
        return f"key:{k[:16]}"
    if mode == "ip_route":
        seg = path.strip("/").split("/")[0] or "root"
        return f"ip:{client_ip or 'unknown'}:{seg}"
    return "global"


def _wants_streaming(request: Request) -> bool:
    if not get_settings().streaming_enabled:
        return False
    if request.headers.get("x-shield-stream", "").lower() == "true":
        return True
    accept = request.headers.get("accept", "").lower()
    return "text/event-stream" in accept


async def require_admin(request: Request) -> JSONResponse | None:
    """Enforce admin-scoped API key or JWT auth on admin endpoints."""
    s = get_settings()
    if not s.admin_auth_required:
        return None
    auth = get_auth()
    if auth.enabled:
        raw_key = auth.extract_key(request)
        if not raw_key:
            get_audit().record(
                category="security",
                action="admin_auth_failed",
                outcome="blocked",
                client_ip=_client_ip(request),
                correlation_id=_correlation_id(request),
                detail={"path": request.url.path},
            )
            return auth.unauthorized_response()
        if not auth.verify_scope(raw_key, required_scope="admin"):
            has_proxy = auth.verify_scope(raw_key, required_scope="proxy")
            get_audit().record(
                category="security",
                action="admin_scope_denied" if has_proxy else "admin_auth_failed",
                outcome="blocked",
                client_ip=_client_ip(request),
                correlation_id=_correlation_id(request),
                detail={"path": request.url.path},
            )
            return auth.forbidden_response() if has_proxy else auth.unauthorized_response()
    if get_jwt_auth().enabled:
        jwt_res = await get_jwt_auth().verify_async(request)
        if not jwt_res.valid:
            get_audit().record(
                category="security",
                action="admin_jwt_failed",
                outcome="blocked",
                client_ip=_client_ip(request),
                correlation_id=_correlation_id(request),
                detail={"path": request.url.path, "error": jwt_res.error},
            )
            return get_jwt_auth().unauthorized_response(jwt_res.error or "Invalid JWT")
    return None


async def proxy_request(request: Request, path: str = "") -> Response:
    start_time = time.perf_counter()
    settings = get_settings()
    services = _effective_services()
    client_ip = _client_ip(request)
    cid = _correlation_id(request)

    with get_tracer().start_span(
        f"proxy {request.method} /{path}",
        incoming_traceparent=request.headers.get("traceparent"),
        attributes={"http.method": request.method, "http.target": path},
    ) as span:
        # ----- 0a. API Key auth -----
        if not get_auth().verify(request, required_scope="proxy"):
            get_audit().record(
                category="security",
                action="api_key_rejected",
                outcome="blocked",
                client_ip=client_ip,
                correlation_id=cid,
                detail={"path": path},
            )
            return get_auth().unauthorized_response()

        # ----- 0b. JWT / OIDC auth -----
        jwt_res = await get_jwt_auth().verify_async(request)
        if not jwt_res.valid:
            get_audit().record(
                category="security",
                action="jwt_rejected",
                outcome="blocked",
                client_ip=client_ip,
                correlation_id=cid,
                detail={"path": path, "error": jwt_res.error},
            )
            return get_jwt_auth().unauthorized_response(jwt_res.error or "Invalid JWT")

        # ----- 1. Non-blocking per-key / global rate limiting -----
        rl_key = _rate_limit_key(request, path, settings.rate_limit_by, client_ip)
        if not await get_rate_limiter().allow_async(rl_key):
            proxy_state.failures += 1
            RATE_LIMIT_THROTTLED.inc()
            REQUESTS_TOTAL.labels(status="throttled").inc()
            get_audit().record(
                category="security",
                action="rate_limit_exceeded",
                outcome="blocked",
                client_ip=client_ip,
                correlation_id=cid,
                detail={"path": path, "key": rl_key},
            )
            return JSONResponse({"error": "RATE_LIMITED"}, status_code=429)

        # ----- 2. Body size limit -----
        body = await request.body()
        if settings.max_body_size > 0 and len(body) > settings.max_body_size:
            proxy_state.failures += 1
            logger.warning(f"Request body too large: {len(body)} bytes")
            return JSONResponse(
                {"error": "payload too large", "max_bytes": settings.max_body_size},
                status_code=413,
            )

        # ----- 3. WAF -----
        query = dict(request.query_params)
        body_preview = body[:16000].decode("utf-8", errors="ignore") if body else ""
        blocked, rule = get_waf().inspect_request(
            path=path,
            query=query,
            raw_body=body_preview,
            content_type=request.headers.get("content-type", ""),
            client_ip=client_ip,
        )
        if blocked:
            proxy_state.failures += 1
            WAF_BLOCKED.inc()
            REQUESTS_TOTAL.labels(status="blocked").inc()
            get_audit().record(
                category="security",
                action="waf_blocked",
                outcome="blocked",
                client_ip=client_ip,
                correlation_id=cid,
                detail={"path": path, "rule": rule},
            )
            logger.warning(f"WAF blocked request path={path} rule={rule}")
            return JSONResponse({"error": "Threat Detected", "rule": rule}, status_code=403)

        if not services:
            return JSONResponse({"error": "no upstream services configured"}, status_code=503)

        # ----- 4. Path-prefix multi-service routing -----
        route_rule = get_route_table().match(path)
        if route_rule:
            candidate_names = [n for n in route_rule.services if n in services]
            upstream_path = get_route_table().rewrite_path(path, route_rule)
        else:
            candidate_names = list(services.keys())
            upstream_path = path

        for name in candidate_names:
            proxy_state.ensure_service(name)

        registry = get_cb_registry()
        lb = get_lb()
        hc = get_health_checker()

        available = []
        for name in candidate_names:
            if settings.health_check_enabled and not hc.is_healthy(name):
                continue
            if await registry.get(name).allow_async():
                available.append(name)

        chosen = lb.choose(available, proxy_state.connections)

        if not chosen:
            proxy_state.failures += 1
            logger.warning("No available upstream (all circuits open, unhealthy, or no services)")
            return JSONResponse({"error": "no available upstream"}, status_code=503)

        base = services[chosen].rstrip("/") + "/"
        target = urljoin(base, upstream_path.lstrip("/"))
        if request.url.query:
            target = f"{target}?{request.url.query}"

        headers = {
            k: v for k, v in request.headers.items()
            if k.lower() not in HOP_BY_HOP
        }
        if settings.tracing_enabled:
            headers["traceparent"] = span.traceparent

        proxy_state.total_requests += 1
        proxy_state.connections[chosen] = proxy_state.connections.get(chosen, 0) + 1
        proxy_state.handled[chosen] = proxy_state.handled.get(chosen, 0) + 1
        ACTIVE_CONNECTIONS.labels(upstream=chosen).set(proxy_state.connections[chosen])

        breaker = registry.get(chosen)
        client = get_http_client()

        # ----- 5a. Streaming mode (SSE / chunked / explicit stream) -----
        if _wants_streaming(request):
            try:
                req = client.build_request(
                    method=request.method,
                    url=target,
                    headers=headers,
                    content=body if body else None,
                )
                upstream_stream = await client.send(req, stream=True)
                if upstream_stream.status_code >= 500:
                    await breaker.record_failure_async()
                    proxy_state.failures += 1
                else:
                    await breaker.record_success_async()
                    proxy_state.success += 1

                resp_headers = {
                    k: v for k, v in upstream_stream.headers.items()
                    if k.lower() not in HOP_BY_HOP
                }
                if settings.tracing_enabled:
                    resp_headers["X-Trace-Id"] = span.trace_id
                    resp_headers["traceparent"] = span.traceparent

                async def _iter_stream():
                    try:
                        async for chunk in upstream_stream.aiter_bytes():
                            yield chunk
                    finally:
                        await upstream_stream.aclose()
                        proxy_state.connections[chosen] = max(
                            0, proxy_state.connections.get(chosen, 1) - 1
                        )
                        ACTIVE_CONNECTIONS.labels(upstream=chosen).set(proxy_state.connections[chosen])

                return StreamingResponse(
                    _iter_stream(),
                    status_code=upstream_stream.status_code,
                    headers=resp_headers,
                    media_type=upstream_stream.headers.get("content-type"),
                )
            except Exception as exc:
                await breaker.record_failure_async()
                proxy_state.failures += 1
                proxy_state.connections[chosen] = max(
                    0, proxy_state.connections.get(chosen, 1) - 1
                )
                ACTIVE_CONNECTIONS.labels(upstream=chosen).set(proxy_state.connections[chosen])
                return JSONResponse(
                    {"error": "upstream stream error", "upstream": chosen, "detail": str(exc)},
                    status_code=502,
                )

        # ----- 5b. Standard buffered mode with retries -----
        async def _do_request() -> httpx.Response:
            return await client.request(
                method=request.method,
                url=target,
                headers=headers,
                content=body if body else None,
            )

        try:
            upstream = await retry_async(
                _do_request,
                max_attempts=settings.retry_max_attempts,
                base_delay=settings.retry_base_delay,
                max_delay=settings.retry_max_delay,
                retry_on=(httpx.TimeoutException, httpx.NetworkError),
            )

            if upstream.status_code >= 500:
                await breaker.record_failure_async()
                proxy_state.failures += 1
                REQUESTS_TOTAL.labels(status="failure").inc()
                UPSTREAM_REQUESTS.labels(upstream=chosen, result="error").inc()
                logger.warning(
                    f"Upstream {chosen} returned {upstream.status_code} "
                    f"(circuit={breaker.state.value})"
                )
            else:
                await breaker.record_success_async()
                proxy_state.success += 1
                REQUESTS_TOTAL.labels(status="success").inc()
                UPSTREAM_REQUESTS.labels(upstream=chosen, result="success").inc()

            CIRCUIT_STATE.labels(upstream=chosen).set(_STATE_TO_NUM.get(breaker.state, 0))
            REQUEST_LATENCY.observe(time.perf_counter() - start_time)

            response_headers = {
                k: v for k, v in upstream.headers.items()
                if k.lower() not in HOP_BY_HOP
            }
            if settings.tracing_enabled:
                response_headers["X-Trace-Id"] = span.trace_id
                response_headers["traceparent"] = span.traceparent

            return Response(
                content=upstream.content,
                status_code=upstream.status_code,
                headers=response_headers,
                media_type=upstream.headers.get("content-type"),
            )

        except httpx.TimeoutException:
            await breaker.record_failure_async()
            CIRCUIT_STATE.labels(upstream=chosen).set(_STATE_TO_NUM.get(breaker.state, 0))
            UPSTREAM_REQUESTS.labels(upstream=chosen, result="timeout").inc()
            REQUEST_LATENCY.observe(time.perf_counter() - start_time)
            proxy_state.failures += 1
            logger.error(f"Timeout talking to {chosen} (circuit={breaker.state.value})")
            return JSONResponse(
                {"error": "upstream timeout", "upstream": chosen},
                status_code=504,
            )
        except Exception as exc:
            await breaker.record_failure_async()
            CIRCUIT_STATE.labels(upstream=chosen).set(_STATE_TO_NUM.get(breaker.state, 0))
            UPSTREAM_REQUESTS.labels(upstream=chosen, result="error").inc()
            REQUEST_LATENCY.observe(time.perf_counter() - start_time)
            proxy_state.failures += 1
            logger.error(f"Error proxying to {chosen}: {exc}")
            return JSONResponse(
                {"error": "upstream error", "upstream": chosen, "detail": str(exc)},
                status_code=502,
            )
        finally:
            proxy_state.connections[chosen] = max(
                0, proxy_state.connections.get(chosen, 1) - 1
            )
            ACTIVE_CONNECTIONS.labels(upstream=chosen).set(proxy_state.connections[chosen])


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------

@router.api_route(
    "/",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
async def proxy_root(request: Request):
    return await proxy_request(request, path="")


@router.api_route(
    "/proxy/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
async def proxy_with_path(request: Request, path: str):
    return await proxy_request(request, path=path)


@router.get("/stats")
async def stats():
    settings = get_settings()
    return {
        "total_requests": proxy_state.total_requests,
        "success": proxy_state.success,
        "failures": proxy_state.failures,
        "handled_distribution": dict(proxy_state.handled),
        "active_connections": dict(proxy_state.connections),
        "lb_algorithm": get_lb().algorithm,
        "services": list(_effective_services().keys()),
        "routes": get_route_table().list_rules(),
        "upstream_health": get_health_checker().status(),
        "circuit_breakers": get_cb_registry().all_status(),
        "rate_limit": get_rate_limiter().status(),
        "waf": get_waf().status(),
        "auth": {
            "api_keys": get_auth().status(),
            "jwt": get_jwt_auth().status(),
        },
        "admin_auth_required": settings.admin_auth_required,
    }


@router.get("/circuits")
async def circuits():
    return {"circuits": get_cb_registry().all_status()}


@router.get("/health/upstreams")
async def upstream_health():
    return {"upstreams": get_health_checker().status()}


# ---------------------------------------------------------------------------
# Protected Admin API
# ---------------------------------------------------------------------------

@router.post("/admin/lb")
async def set_lb_algorithm(request: Request, payload: dict):
    if err := await require_admin(request):
        return err
    algorithm = payload.get("algorithm")
    if algorithm not in ("least_connections", "round_robin", "random"):
        return JSONResponse(
            {"error": "algorithm must be least_connections | round_robin | random"},
            status_code=400,
        )
    get_lb().set_algorithm(algorithm)
    await get_cp_sync().publish_async({"lb_algorithm": algorithm})
    get_audit().record(
        category="admin",
        action="set_lb_algorithm",
        outcome="changed",
        client_ip=_client_ip(request),
        correlation_id=_correlation_id(request),
        detail={"algorithm": algorithm},
    )
    logger.info(f"Load balancer algorithm set to {algorithm}")
    return {"lb_algorithm": algorithm}


@router.post("/admin/circuits/reset")
async def reset_circuits(request: Request):
    if err := await require_admin(request):
        return err
    get_cb_registry().reset_all()
    get_audit().record(
        category="admin",
        action="reset_circuits",
        outcome="changed",
        client_ip=_client_ip(request),
        correlation_id=_correlation_id(request),
    )
    logger.info("All circuit breakers reset")
    return {"status": "reset"}


@router.post("/admin/rate_limit")
async def set_rate_limit(request: Request, payload: dict):
    if err := await require_admin(request):
        return err
    max_tps = payload.get("max_tps")
    if max_tps is None or int(max_tps) < 1:
        return JSONResponse({"error": "max_tps must be >= 1"}, status_code=400)
    get_rate_limiter().set_limit(int(max_tps))
    await get_cp_sync().publish_async({"max_tps": int(max_tps)})
    get_audit().record(
        category="admin",
        action="set_rate_limit",
        outcome="changed",
        client_ip=_client_ip(request),
        correlation_id=_correlation_id(request),
        detail={"max_tps": int(max_tps)},
    )
    logger.info(f"Rate limit set to {max_tps} TPS")
    return get_rate_limiter().status()


@router.post("/admin/waf")
async def set_waf(request: Request, payload: dict):
    if err := await require_admin(request):
        return err
    enabled = payload.get("enabled")
    if enabled is None:
        return JSONResponse({"error": "enabled (bool) required"}, status_code=400)
    get_waf().set_enabled(bool(enabled))
    await get_cp_sync().publish_async({"waf_enabled": bool(enabled)})
    get_audit().record(
        category="admin",
        action="set_waf",
        outcome="changed",
        client_ip=_client_ip(request),
        correlation_id=_correlation_id(request),
        detail={"enabled": bool(enabled)},
    )
    logger.info(f"WAF enabled={bool(enabled)}")
    return get_waf().status()


@router.post("/admin/waf/rules")
async def set_waf_rules(request: Request, payload: dict):
    if err := await require_admin(request):
        return err
    waf = get_waf()
    if "custom_rules" in payload:
        waf.set_custom_rules(list(payload["custom_rules"]))
    if "ip_allowlist" in payload or "ip_denylist" in payload:
        waf.set_ip_lists(
            allowlist=payload.get("ip_allowlist"),
            denylist=payload.get("ip_denylist"),
        )
    get_audit().record(
        category="admin",
        action="update_waf_rules",
        outcome="changed",
        client_ip=_client_ip(request),
        correlation_id=_correlation_id(request),
        detail=waf.status(),
    )
    return waf.status()


@router.get("/admin/routes")
async def get_routes(request: Request):
    if err := await require_admin(request):
        return err
    return {"routes": get_route_table().list_rules()}


@router.post("/admin/routes")
async def set_routes(request: Request, payload: dict):
    if err := await require_admin(request):
        return err
    rules = payload.get("routes")
    if not isinstance(rules, list):
        return JSONResponse({"error": "routes list required"}, status_code=400)
    get_route_table().set_rules(rules)
    await get_cp_sync().publish_async({"routes": get_route_table().list_rules()})
    get_audit().record(
        category="admin",
        action="update_routes",
        outcome="changed",
        client_ip=_client_ip(request),
        correlation_id=_correlation_id(request),
        detail={"count": len(rules)},
    )
    return {"routes": get_route_table().list_rules()}


@router.get("/admin/audit")
async def get_audit_events(request: Request, limit: int = 100, category: str | None = None):
    if err := await require_admin(request):
        return err
    return {"events": get_audit().recent(limit=limit, category=category)}


@router.get("/admin/config")
async def get_config(request: Request):
    """Return non-sensitive runtime configuration."""
    if err := await require_admin(request):
        return err
    s = get_settings()
    return {
        "app_name": s.app_name,
        "app_version": s.app_version,
        "lb_algorithm": s.lb_algorithm,
        "max_tps": s.max_tps,
        "rate_limit_by": s.rate_limit_by,
        "waf_enabled": s.waf_enabled,
        "max_body_size": s.max_body_size,
        "backend_timeout": s.backend_timeout,
        "backend_connect_timeout": s.backend_connect_timeout,
        "cb_failure_threshold": s.cb_failure_threshold,
        "cb_recovery_timeout": s.cb_recovery_timeout,
        "retry_max_attempts": s.retry_max_attempts,
        "jwt_enabled": s.jwt_enabled,
        "tracing_enabled": s.tracing_enabled,
        "discovery_enabled": s.discovery_enabled,
        "health_check_enabled": s.health_check_enabled,
        "streaming_enabled": s.streaming_enabled,
        "routes": get_route_table().list_rules(),
        "services": list(_effective_services().keys()),
    }


@router.post("/admin/config/reload")
async def reload_config(request: Request):
    """Reload settings from environment / .env."""
    if err := await require_admin(request):
        return err
    global _rate_limiter, _auth, _jwt_auth, _cb_registry, _waf, _tracer, _route_table
    s = reload_settings()
    get_lb().set_algorithm(s.lb_algorithm)
    _route_table = RouteTable(s.routes)
    _waf = WAF(
        enabled=s.waf_enabled,
        custom_rules=s.get_list(s.waf_custom_rules),
        ip_allowlist=s.get_list(s.waf_ip_allowlist),
        ip_denylist=s.get_list(s.waf_ip_denylist),
    )
    _rate_limiter = create_rate_limiter(s.max_tps, redis_url=s.redis_url)
    _cb_registry = create_cb_registry(
        failure_threshold=s.cb_failure_threshold,
        recovery_timeout=s.cb_recovery_timeout,
        redis_url=s.redis_url,
    )
    _auth = APIKeyAuth(keys=s.get_api_keys())
    _jwt_auth = JWTAuth(
        enabled=s.jwt_enabled,
        secret=s.jwt_secret,
        issuer=s.jwt_issuer,
        audience=s.jwt_audience,
        algorithms=s.get_list(s.jwt_algorithms) or ["HS256"],
        jwks_url=s.jwt_jwks_url,
        jwks_ttl=s.jwt_jwks_ttl,
    )
    _tracer = Tracer(service_name=s.otel_service_name, enabled=s.tracing_enabled)
    await close_http_client()
    get_audit().record(
        category="admin",
        action="config_reload",
        outcome="changed",
        client_ip=_client_ip(request),
        correlation_id=_correlation_id(request),
    )
    logger.info("Configuration reloaded from environment")
    return {
        "status": "reloaded",
        "lb_algorithm": s.lb_algorithm,
        "max_tps": s.max_tps,
        "waf_enabled": s.waf_enabled,
        "auth": _auth.status(),
        "jwt": _jwt_auth.status(),
        "services": list(_effective_services().keys()),
    }
