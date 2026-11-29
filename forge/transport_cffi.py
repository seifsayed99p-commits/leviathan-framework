from __future__ import annotations
# forge/transport_cffi.py — v22.3
# Adds: dynamic request signing via RequestSigner (fixes 403)
#       geo-location headers via DeliveryArea (fixes 451)
import asyncio, logging, random
from urllib.parse import urlsplit
from curl_cffi.requests import AsyncSession, BrowserType
from .harvester   import Config, FetchResult
from .frida_bridge import FridaBridge
from .adaptive    import AdaptiveSemaphore
from .signer      import RequestSigner, NullSigner, signer_from_frida
from .location    import DeliveryArea, AREA_A

logger = logging.getLogger("forge.transport.cffi")

_PROFILES: list[BrowserType] = [
    BrowserType.chrome120,
    BrowserType.chrome119,
    BrowserType.chrome116,
    BrowserType.chrome110,
]

_APP_HEADERS = {
    "Accept":        "application/json, text/plain, */*",
    "Accept-Encoding": "gzip, deflate, br",
    "x-platform":   "android",
    "x-app-version": "4.2.1",
    "x-client-type": "consumer",   # consumer, not merchant — fixes wrong catalog
}


class CffiTransport:
    """
    v22.3 transport:
    - TLS impersonation    → curl_cffi Chrome profile (JA3/JA4)
    - Request signing      → fresh x-signature per request (fixes 403)
    - Location headers     → geo-validation for target area (fixes 451)
    - Live header inject   → Frida bridge for session tokens
    - Adaptive semaphore   → shared across workers, rate-limit aware
    """

    def __init__(
        self,
        config:    Config,
        frida:     FridaBridge   | None     = None,
        semaphore: AdaptiveSemaphore | None = None,
        signer:    RequestSigner | NullSigner | None = None,
        area:      DeliveryArea | None      = None,
    ) -> None:
        self._config    = config
        self._frida     = frida
        self._max_bytes = config.max_response_bytes
        self._profile   = random.choice(_PROFILES)
        self._signer    = signer or NullSigner()
        self._area      = area or AREA_A
        parsed          = urlsplit(config.base_url)
        self._host      = parsed.netloc

        static_headers = {
            **_APP_HEADERS,
            **self._area.headers(),   # geo headers
            **config.headers,
        }

        self._session = AsyncSession(
            impersonate   = self._profile,
            headers       = static_headers,
            max_redirects = 0,
            timeout       = config.timeout_seconds,
            verify        = True,
        )
        self._sem        = semaphore if semaphore is not None else AdaptiveSemaphore(
            ceiling=config.max_concurrency, floor=1, recovery_seconds=60.0,
        )
        self._rate_hits  = 0
        self._auth_fails = 0
        self._geo_fails  = 0
        logger.info(
            "cffi_transport_init profile=%s area=%s signing=%s",
            self._profile,
            self._area.city,
            type(self._signer).__name__,
        )

    async def _live_headers(self) -> dict[str, str]:
        if self._frida is None:
            return {}
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._frida.get_headers)

    async def _do_fetch(
        self, url: str, extra: dict[str, str], path: str
    ) -> FetchResult:
        # compute fresh signature for this exact request
        sig_headers = self._signer.sign("GET", self._host, path)
        merged      = {**extra, **sig_headers}   # sig overrides any stale captured sig

        try:
            resp = await self._session.get(url, headers=merged, stream=False)
        except Exception as exc:
            name = type(exc).__name__
            return FetchResult(0, b"", "timeout" if "Timeout" in name else "transport_error")

        code = resp.status_code

        if code == 451:
            # geo-restriction — area headers not matching or missing
            return FetchResult(451, b"", "http_451_geo")

        if code == 429:
            return FetchResult(429, b"", "http_429")

        if code in {401, 403}:
            return FetchResult(code, b"", f"http_{code}_sig")

        if code != 200:
            return FetchResult(code, b"", f"http_{code}")

        body = resp.content
        if len(body) > self._max_bytes:
            return FetchResult(200, b"", "response_too_large")

        return FetchResult(200, body)

    async def fetch(self, url: str) -> FetchResult:
        live = await self._live_headers()
        path = urlsplit(url).path

        async with self._sem:
            result = await self._do_fetch(url, live, path)

        if result.status == 429:
            self._rate_hits += 1
            logger.warning("rate_limited url=%s", url)
            await self._sem.signal_rate_limit()

        elif result.status == 451:
            self._geo_fails += 1
            logger.error(
                "geo_blocked url=%s area=%s — check --area flag",
                url, self._area.city,
            )

        elif result.status in {401, 403}:
            self._auth_fails += 1
            logger.warning(
                "auth_failure code=%d url=%s — signing key may be stale",
                result.status, url,
            )
            if self._frida is not None:
                loop = asyncio.get_running_loop()
                await loop.run_in_executor(None, self._frida.force_on_auth_failure)

        elif result.error is None:
            self._sem.signal_success()

        return result

    async def aclose(self) -> None:
        await self._session.close()

    @property
    def rate_hit_count(self) -> int:  return self._rate_hits
    @property
    def auth_fail_count(self) -> int: return self._auth_fails
    @property
    def geo_fail_count(self)  -> int: return self._geo_fails
    @property
    def adaptive_target(self) -> int: return self._sem.target
