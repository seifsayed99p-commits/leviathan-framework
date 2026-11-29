from __future__ import annotations
import asyncio, logging, time

logger = logging.getLogger("forge.adaptive")

class AdaptiveSemaphore:
    def __init__(self, ceiling: int = 4, floor: int = 1, recovery_seconds: float = 60.0) -> None:
        self._ceiling  = max(1, ceiling)
        self._floor    = max(1, floor)
        self._target   = self._ceiling
        self._recovery = recovery_seconds
        self._last_hit = 0.0
        self._held     = 0
        self._sem      = asyncio.Semaphore(self._ceiling)

    async def signal_rate_limit(self) -> None:
        new = max(self._floor, self._target // 2)
        to_drain = self._target - new
        if to_drain <= 0: return
        self._target = new
        self._last_hit = time.monotonic()
        for _ in range(to_drain):
            await self._sem.acquire()
            self._held += 1
        logger.warning("adaptive_halved target=%d held=%d", self._target, self._held)

    def signal_success(self) -> None:
        if self._held == 0 or self._target >= self._ceiling: return
        if time.monotonic() - self._last_hit < self._recovery: return
        self._held -= 1
        self._target = min(self._ceiling, self._target + 1)
        self._sem.release()
        logger.info("adaptive_recovered target=%d held=%d", self._target, self._held)

    async def __aenter__(self) -> "AdaptiveSemaphore":
        await self._sem.acquire()
        return self

    async def __aexit__(self, *_: object) -> None:
        self._sem.release()

    @property
    def target(self) -> int:
        return self._target
