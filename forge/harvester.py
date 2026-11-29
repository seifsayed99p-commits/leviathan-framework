from __future__ import annotations
import asyncio, logging, random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit
from .models import (
    Batch, InvalidRecord, Product, Receipt, RunReport,
    canonical_batch_id, identifier, parse_product, strict_json_loads,
)
from .writer import PersistenceWriter, WriterError

logger = logging.getLogger("forge.harvester")
class ShutdownIncomplete(RuntimeError): pass

@dataclass(frozen=True, slots=True)
class FetchResult: status: int; body: bytes; error: str | None = None

class Transport(Protocol):
    async def fetch(self, url: str) -> FetchResult: ...
    async def aclose(self) -> None: ...

@dataclass(slots=True)
class Config:
    base_url:              str
    path_template:         str             = "/stores/{store_id}/products"
    items_path:            tuple[str, ...] = ("data", "food_list")
    max_concurrency:       int             = 4
    max_response_bytes:    int             = 8 * 1024 * 1024
    max_items_per_response: int            = 5000
    max_attempts:          int             = 3
    timeout_seconds:       float           = 15.0
    shutdown_grace_seconds: float          = 20.0
    headers:               dict[str, str]  = field(default_factory=dict)

class HttpxTransport:
    def __init__(self, config: Config) -> None:
        import httpx
        self._max_bytes = config.max_response_bytes
        self._client    = httpx.AsyncClient(
            base_url         = config.base_url,
            timeout          = httpx.Timeout(config.timeout_seconds, connect=5.0),
            limits           = httpx.Limits(max_connections=4, max_keepalive_connections=2),
            follow_redirects = False,
            trust_env        = False,
            headers          = config.headers,
        )
    async def fetch(self, url: str) -> FetchResult:
        import httpx
        try:
            async with self._client.stream("GET", url) as response:
                if response.status_code != 200:
                    return FetchResult(response.status_code, b"", f"http_{response.status_code}")
                declared = response.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > self._max_bytes:
                    return FetchResult(200, b"", "response_too_large")
                chunks = bytearray(); size = 0
                async for chunk in response.aiter_bytes(65536):
                    size += len(chunk)
                    if size > self._max_bytes:
                        return FetchResult(200, b"", "response_too_large")
                    chunks.extend(chunk)
                return FetchResult(200, bytes(chunks))
        except httpx.TimeoutException:   return FetchResult(0, b"", "timeout")
        except httpx.TransportError:     return FetchResult(0, b"", "transport_error")
    async def aclose(self) -> None: await self._client.aclose()


class Harvester:
    def __init__(
        self,
        writer:            PersistenceWriter,
        transport_factory: Callable[[], Transport],
        config:            Config,
    ) -> None:
        self.writer            = writer
        self.transport_factory = transport_factory
        self.config            = config
        self._inflight: dict[str, asyncio.Task[Receipt]] = {}

    async def _fetch_with_retry(
        self, transport: Transport, url: str, stop: asyncio.Event
    ) -> FetchResult:
        result = FetchResult(0, b"", "stopped")
        for attempt in range(self.config.max_attempts):
            if stop.is_set(): return FetchResult(0, b"", "stopped")
            result = await transport.fetch(url)
            if result.error is None: return result
            # 451 geo-block: no point retrying — wrong area, not transient
            if result.status == 451: return result
            retryable = (
                result.status in {429, 503}
                or result.error in {"timeout", "transport_error"}
            )
            if not retryable or attempt == self.config.max_attempts - 1:
                return result
            delay = min(2 ** attempt, 8) + random.uniform(0.0, 0.25)
            try: await asyncio.wait_for(stop.wait(), timeout=delay)
            except asyncio.TimeoutError: pass
        return result

    async def _collect_store(
        self,
        transport: Transport,
        store_id:  str,
        stop:      asyncio.Event,
        counters:  Any,
    ) -> Batch | None:
        url     = self.config.path_template.format(store_id=store_id)
        fetched = await self._fetch_with_retry(transport, url, stop)

        if fetched.error is not None:
            if fetched.status == 451: counters.geo_blocks += 1
            else:                     counters.fetch_failures += 1
            return None

        try:    payload = strict_json_loads(fetched.body)
        except (ValueError, RecursionError): counters.malformed += 1; return None

        node: Any = payload
        for key in self.config.items_path:
            if not isinstance(node, dict): counters.schema_failures += 1; return None
            node = node.get(key)
        if not isinstance(node, list): counters.schema_failures += 1; return None
        if not node:
            counters.zero_stores += 1
            return Batch(canonical_batch_id(store_id, ()), store_id, (), True)

        truncated = len(node) > self.config.max_items_per_response
        if truncated: counters.truncated += 1

        products: list[Product] = []
        for raw in node[: self.config.max_items_per_response]:
            try: products.append(parse_product(raw, store_id))
            except InvalidRecord as exc:
                counters.invalid_records += 1
                counters.invalid_reasons[exc.reason] = (
                    counters.invalid_reasons.get(exc.reason, 0) + 1
                )
        if not products: counters.schema_failures += 1; return None
        records = tuple(products); counters.accepted += len(records)
        return Batch(
            canonical_batch_id(store_id, records),
            store_id, records,
            complete_store=not truncated,
        )

    async def _worker(
        self,
        worker_id: int,
        targets:   asyncio.Queue,
        results:   asyncio.Queue,
        stop:      asyncio.Event,
        counters:  Any,
    ) -> None:
        transport = None
        try:
            transport = self.transport_factory()
            while not stop.is_set():
                try: store_id = await asyncio.wait_for(targets.get(), timeout=0.25)
                except asyncio.TimeoutError: continue
                if store_id is None: return
                try:
                    batch = await self._collect_store(transport, store_id, stop, counters)
                    if batch is not None: await results.put(batch)
                except asyncio.CancelledError: raise
                except Exception as exc:
                    counters.worker_errors += 1
                    logger.error(
                        "store_failed worker=%s store=%s error=%s",
                        worker_id, store_id, type(exc).__name__,
                    )
                finally: targets.task_done()
        finally:
            if transport is not None:
                try: await transport.aclose()
                except Exception: pass

    def _apply_receipt(self, receipt: Receipt, report: RunReport) -> None:
        if receipt.status   == "committed": report.committed_records += receipt.records
        elif receipt.status == "duplicate": report.duplicate_batches += 1
        else:                               report.failed_batches    += 1

    async def _commit(
        self, batch: Batch, expected: set, report: RunReport
    ) -> None:
        report.accepted_records += len(batch.products)
        expected.update((p.store_id, p.product_id) for p in batch.products)
        task = asyncio.create_task(
            self.writer.submit(
                batch.batch_id, batch.products,
                batch.store_id if batch.complete_store else None,
            )
        )
        self._inflight[batch.batch_id] = task
        receipt = await asyncio.shield(task)
        self._inflight.pop(batch.batch_id, None)
        self._apply_receipt(receipt, report)

    async def _collect_inflight(self, report: RunReport) -> None:
        if not self._inflight: return
        outcomes = await asyncio.gather(*self._inflight.values(), return_exceptions=True)
        for outcome in outcomes:
            if isinstance(outcome, Receipt): self._apply_receipt(outcome, report)
            else:                            report.unacknowledged += 1
        self._inflight.clear()

    async def _run_body(self, store_ids: Sequence[str]) -> RunReport:
        report = RunReport()

        class C:
            accepted = fetch_failures = malformed = schema_failures = 0
            invalid_records = zero_stores = truncated = worker_errors = 0
            geo_blocks = 0
            invalid_reasons: dict = {}

        counters    = C()
        targets     = asyncio.Queue()
        results     = asyncio.Queue(maxsize=self.config.max_concurrency)
        stop        = asyncio.Event()
        expected:  set = set()
        workers:   list = []
        coordinator     = None

        try:
            processed = await self.writer.processed_stores()
            seen      = set(processed)
            report.skipped_stores = 0
            for raw in store_ids:
                store_id = identifier(raw, "store_id")
                if store_id in seen: report.skipped_stores += 1; continue
                seen.add(store_id); targets.put_nowait(store_id)
            for _ in range(self.config.max_concurrency):
                targets.put_nowait(None)
            workers     = [
                asyncio.create_task(self._worker(i, targets, results, stop, counters))
                for i in range(self.config.max_concurrency)
            ]
            async def finish_workers():
                await asyncio.gather(*workers); await results.put(None)
            coordinator = asyncio.create_task(finish_workers())
            while True:
                batch = await results.get()
                if batch is None: break
                await self._commit(batch, expected, report)
            await coordinator

        except asyncio.CancelledError: report.interrupted = True
        except Exception as exc:
            report.fatal_error = type(exc).__name__; report.interrupted = True

        finally:
            stop.set()
            for task in workers:
                if not task.done(): task.cancel()
            if coordinator is not None and not coordinator.done():
                coordinator.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            if coordinator is not None:
                await asyncio.gather(coordinator, return_exceptions=True)
            try:
                await self._collect_inflight(report)
                while True:
                    try: batch = results.get_nowait()
                    except asyncio.QueueEmpty: break
                    if batch is None: continue
                    await self._commit(batch, expected, report)
                await self._collect_inflight(report)
                stats = await self.writer.stats()
                report.unique_products      = stats["products"]
                report.dead_letter_batches  = stats["failed_batches"]
                if expected:
                    found              = await self.writer.verify_keys(tuple(sorted(expected)))
                    report.missing_keys = len(expected) - found
                report.malformed_responses  = counters.malformed
                report.invalid_records      = counters.invalid_records
                report.zero_product_stores  = counters.zero_stores
                report.schema_failures      = counters.schema_failures
                report.fetch_failures       = counters.fetch_failures + counters.geo_blocks
                report.truncated_responses  = counters.truncated
                report.invalid_reasons      = dict(counters.invalid_reasons)
                report.verification = (
                    "VERIFIED"
                    if not report.interrupted
                    and report.failed_batches  == 0
                    and report.unacknowledged  == 0
                    and report.missing_keys    == 0
                    and report.fatal_error     is None
                    and counters.geo_blocks    == 0
                    else "PARTIAL"
                )
            except Exception as exc:
                report.fatal_error  = report.fatal_error or type(exc).__name__
                report.verification = "PARTIAL"
            finally:
                close_task = asyncio.create_task(self.writer.aclose())
                try: await asyncio.shield(close_task)
                except (asyncio.CancelledError, Exception):
                    report.verification = "PARTIAL"
        return report

    async def run(self, store_ids: Sequence[str]) -> RunReport:
        body = asyncio.create_task(self._run_body(store_ids))
        try: return await asyncio.shield(body)
        except asyncio.CancelledError:
            try:
                return await asyncio.wait_for(
                    asyncio.shield(body),
                    timeout=self.config.shutdown_grace_seconds,
                )
            except (asyncio.TimeoutError, asyncio.CancelledError):
                body.cancel()
                await asyncio.gather(body, return_exceptions=True)
                raise ShutdownIncomplete("shutdown_exceeded_grace_period") from None
        except WriterError as exc:
            raise ShutdownIncomplete(str(exc)) from exc
