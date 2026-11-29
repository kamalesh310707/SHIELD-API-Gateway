"""
Kubernetes Service Discovery (Endpoints API) for S.H.I.E.L.D.

Watches configured Kubernetes Service Endpoints in-cluster using the
ServiceAccount token and CA certificate, and exposes discovered pod URLs
as upstream targets.
"""

import asyncio
from pathlib import Path

import httpx

from shield.observability.logging import get_logger

logger = get_logger("shield.discovery")

K8S_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
K8S_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
K8S_API_SERVER = "https://kubernetes.default.svc"


def parse_endpoints_payload(
    payload: dict,
    service_name: str,
    scheme: str = "http",
    default_port: int = 8080,
) -> dict[str, str]:
    """
    Convert a Kubernetes Endpoints JSON response into `{instance_name: url}`.
    """
    discovered: dict[str, str] = {}
    subsets = payload.get("subsets", [])
    idx = 0
    for subset in subsets:
        ports = subset.get("ports") or []
        port = ports[0].get("port", default_port) if ports else default_port
        for addr in subset.get("addresses") or []:
            ip = addr.get("ip")
            if ip:
                idx += 1
                discovered[f"{service_name}-{idx}"] = f"{scheme}://{ip}:{port}"
    return discovered


class K8sServiceDiscovery:
    def __init__(
        self,
        namespace: str = "default",
        services: list[str] | None = None,
        port: int = 8080,
        scheme: str = "http",
        poll_interval: float = 15.0,
        api_server: str = K8S_API_SERVER,
    ):
        self.namespace = namespace
        self.services = [s.strip() for s in (services or []) if s.strip()]
        self.port = port
        self.scheme = scheme
        self.poll_interval = poll_interval
        self.api_server = api_server.rstrip("/")
        self._targets: dict[str, str] = {}
        self._task: asyncio.Task | None = None

    @property
    def targets(self) -> dict[str, str]:
        return dict(self._targets)

    async def refresh_once(self, client: httpx.AsyncClient | None = None) -> dict[str, str]:
        if not self.services:
            return {}

        token = K8S_TOKEN_PATH.read_text().strip() if K8S_TOKEN_PATH.exists() else None
        verify: str | bool = str(K8S_CA_PATH) if K8S_CA_PATH.exists() else True
        headers = {"Authorization": f"Bearer {token}"} if token else {}

        new_targets: dict[str, str] = {}
        own_client = client is None
        if own_client:
            client = httpx.AsyncClient(verify=verify, timeout=5.0)

        try:
            for svc in self.services:
                url = f"{self.api_server}/api/v1/namespaces/{self.namespace}/endpoints/{svc}"
                try:
                    resp = await client.get(url, headers=headers)
                    if resp.status_code == 200:
                        new_targets.update(
                            parse_endpoints_payload(
                                resp.json(),
                                service_name=svc,
                                scheme=self.scheme,
                                default_port=self.port,
                            )
                        )
                except Exception as exc:
                    logger.warning(f"K8s discovery failed for {svc}: {exc}")
        finally:
            if own_client:
                await client.aclose()

        if new_targets:
            self._targets = new_targets
        return self.targets

    async def _poll_loop(self) -> None:
        while True:
            await self.refresh_once()
            await asyncio.sleep(self.poll_interval)

    def start(self) -> None:
        if self._task is None and self.services:
            self._task = asyncio.create_task(self._poll_loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
