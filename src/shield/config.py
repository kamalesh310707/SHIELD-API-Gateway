"""
Application configuration using Pydantic Settings.
Supports reload via clear_settings_cache().
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Application
    app_name: str = "S.H.I.E.L.D"
    app_version: str = "1.0.0"
    debug: bool = False
    host: str = "0.0.0.0"
    port: int = 8080

    # Logging
    log_level: str = "INFO"
    log_json: bool = True

    # Upstream services & path routing
    services: str = "service1=http://service1:5000,service2=http://service2:5000,service3=http://service3:5000"
    routes: str = ""
    streaming_enabled: bool = True

    # Active upstream health checks
    health_check_enabled: bool = False
    health_check_path: str = "/health"
    health_check_interval: float = 10.0
    health_check_timeout: float = 2.0

    # Load balancing
    lb_algorithm: str = "least_connections"
    default_region: str = "us-east"

    # Resilience & Timeout Budgets
    backend_timeout: float = 5.0
    backend_connect_timeout: float = 2.0
    backend_read_timeout: float = 5.0
    backend_write_timeout: float = 5.0
    backend_pool_timeout: float = 2.0
    http_max_connections: int = 200
    http_max_keepalive_connections: int = 50
    cb_failure_threshold: int = 3
    cb_recovery_timeout: float = 10.0
    retry_max_attempts: int = 2
    retry_base_delay: float = 0.05
    retry_max_delay: float = 1.0

    # Security
    max_tps: int = 1000
    rate_limit_by: str = "global"  # global | ip | key | ip_route
    waf_enabled: bool = True
    waf_custom_rules: str = ""
    waf_ip_allowlist: str = ""
    waf_ip_denylist: str = ""
    max_body_size: int = 1_048_576

    # Auth – comma-separated API keys. Empty = auth disabled.
    api_keys: str = ""
    # Protect admin endpoints with API key when auth is enabled
    admin_auth_required: bool = True

    # JWT / OIDC Auth
    jwt_enabled: bool = False
    jwt_secret: str = ""
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    jwt_algorithms: str = "HS256"
    jwt_jwks_url: str | None = None
    jwt_jwks_ttl: float = 300.0

    # mTLS (upstream & client TLS)
    upstream_ca_file: str | None = None
    upstream_mtls_cert: str | None = None
    upstream_mtls_key: str | None = None
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    tls_ca_file: str | None = None

    # Audit Logging
    audit_enabled: bool = True
    audit_max_events: int = 1000

    # Observability / Tracing
    tracing_enabled: bool = True
    otel_service_name: str = "shield-gateway"
    otel_exporter_endpoint: str | None = None

    # Kubernetes Service Discovery
    discovery_enabled: bool = False
    discovery_namespace: str = "default"
    discovery_services: str = ""
    discovery_poll_interval: float = 15.0
    discovery_port: int = 8080
    discovery_scheme: str = "http"

    # Redis (optional) – enables distributed rate limiting & circuit breakers
    redis_url: str | None = None

    def get_services(self) -> dict[str, str]:
        result = {}
        for item in self.services.split(","):
            item = item.strip()
            if "=" in item:
                name, url = item.split("=", 1)
                result[name.strip()] = url.strip()
        return result

    def get_api_keys(self) -> list[str]:
        if not self.api_keys.strip():
            return []
        return [k.strip() for k in self.api_keys.split(",") if k.strip()]

    def get_list(self, raw: str) -> list[str]:
        if not raw.strip():
            return []
        return [item.strip() for item in raw.split(",") if item.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


def clear_settings_cache() -> None:
    get_settings.cache_clear()


def reload_settings() -> Settings:
    clear_settings_cache()
    return get_settings()
