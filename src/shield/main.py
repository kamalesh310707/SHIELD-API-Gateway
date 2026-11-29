"""
S.H.I.E.L.D Gateway – Application Entry Point
Phase 5: Production Hardening
"""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse

from shield import __version__
from shield.config import get_settings
from shield.observability.logging import get_logger, setup_logging
from shield.observability.metrics import metrics_response
from shield.observability.middleware import CorrelationIdMiddleware
from shield.proxy.router import (
    close_http_client,
    get_cp_sync,
    get_discovery,
    get_health_checker,
    get_lb,
    get_rate_limiter,
    get_route_table,
    get_waf,
)
from shield.proxy.router import router as proxy_router

setup_logging()
logger = get_logger("shield")


def _dashboard_dir() -> Path:
    candidates = [
        Path(__file__).resolve().parent.parent.parent / "dashboard",
        Path("/app/dashboard"),
        Path("dashboard"),
    ]
    for c in candidates:
        if (c / "index.html").exists():
            return c
    return candidates[0]


DASHBOARD_DIR = _dashboard_dir()


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    logger.info(f"Starting {settings.app_name} v{__version__}")
    logger.info(f"Services: {list(settings.get_services().keys())}")
    logger.info(
        f"LB={settings.lb_algorithm} WAF={settings.waf_enabled} "
        f"max_tps={settings.max_tps} timeout={settings.backend_timeout}s"
    )
    disc = get_discovery()
    if disc:
        disc.start()
        logger.info("Kubernetes service discovery started")
    hc = get_health_checker() if settings.health_check_enabled else None
    if hc:
        hc.start()
        logger.info("Active upstream health checker started")
    synced = await get_cp_sync().fetch_async()
    if synced:
        if "lb_algorithm" in synced:
            get_lb().set_algorithm(synced["lb_algorithm"])
        if "max_tps" in synced:
            get_rate_limiter().set_limit(int(synced["max_tps"]))
        if "waf_enabled" in synced:
            get_waf().set_enabled(bool(synced["waf_enabled"]))
        if "routes" in synced and isinstance(synced["routes"], list):
            get_route_table().set_rules(synced["routes"])
    yield
    # Graceful shutdown: drain HTTP connection pool and stop background tasks
    if hc:
        await hc.stop()
    if disc:
        await disc.stop()
    await close_http_client()
    logger.info("Graceful shutdown initiated – draining in-flight requests")
    logger.info("S.H.I.E.L.D stopped")


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        description="Resilience-first API Gateway",
        version=__version__,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(CorrelationIdMiddleware)

    app.include_router(proxy_router)

    @app.get("/metrics")
    async def metrics():
        body, content_type = metrics_response()
        return Response(content=body, media_type=content_type)

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": __version__,
        }

    @app.get("/ready")
    async def ready():
        return {"status": "ready"}

    @app.get("/ping")
    async def ping():
        return {"pong": True}

    if DASHBOARD_DIR.exists() and (DASHBOARD_DIR / "index.html").exists():
        @app.get("/dashboard")
        @app.get("/dashboard/")
        @app.get("/ui")
        async def dashboard():
            return FileResponse(DASHBOARD_DIR / "index.html")

        @app.get("/ui/")
        async def ui_redirect():
            return RedirectResponse(url="/dashboard")

    return app


app = create_app()
