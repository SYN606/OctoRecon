import asyncio
import ipaddress
from typing import Any, Dict, Optional

import httpx

from config import FOLLOW_REDIRECTS, MAX_CONCURRENT, RANDOM_USER_AGENT, TIMEOUT, USER_AGENT, VERIFY_SSL
from core.user_agents import get_random_browser_headers


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Returns True if the IP is loopback, private, link-local, multicast, or reserved (SSRF protection)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


class HTTPClient:
    def __init__(self, max_concurrent: Optional[int] = None, random_agent: Optional[bool] = None):
        concurrency = max_concurrent or MAX_CONCURRENT
        self.random_agent = RANDOM_USER_AGENT if random_agent is None else random_agent
        self.semaphore = asyncio.Semaphore(concurrency)
        self._closed = False
        limits = httpx.Limits(max_keepalive_connections=50, max_connections=200, keepalive_expiry=30.0)
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(TIMEOUT, connect=10.0),
            headers={"User-Agent": USER_AGENT},
            follow_redirects=FOLLOW_REDIRECTS,
            verify=VERIFY_SSL,
            limits=limits,
        )

    async def __aenter__(self) -> "HTTPClient":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    def _prepare_kwargs(self, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        """Injects a rotated browser header profile when random_agent is active and no explicit User-Agent was provided."""
        if not self.random_agent:
            return kwargs
        updated = dict(kwargs)
        caller_headers = dict(updated.get("headers") or {})
        has_explicit_ua = any(k.lower() == "user-agent" for k in caller_headers)
        if not has_explicit_ua:
            merged = get_random_browser_headers()
            merged.update(caller_headers)
            updated["headers"] = merged
        return updated

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        async with self.semaphore:
            return await self.client.get(url, **self._prepare_kwargs(kwargs))

    async def head(self, url: str, **kwargs: Any) -> httpx.Response:
        async with self.semaphore:
            return await self.client.head(url, **self._prepare_kwargs(kwargs))

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        async with self.semaphore:
            return await self.client.post(url, **self._prepare_kwargs(kwargs))

    async def options(self, url: str, **kwargs: Any) -> httpx.Response:
        async with self.semaphore:
            return await self.client.options(url, **self._prepare_kwargs(kwargs))

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        async with self.semaphore:
            return await self.client.request(method, url, **self._prepare_kwargs(kwargs))

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            await self.client.aclose()
