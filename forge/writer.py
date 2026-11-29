from __future__ import annotations
import asyncio, concurrent.futures as futures, json, queue, random, sqlite3, threading, time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from .models import Product, Receipt

SQLITE_BUSY = 5; SQLITE_LOCKED = 6; SQLITE_BUSY_SNAPSHOT = 517
_TRANSIENT_CODES = frozenset({SQLITE_BUSY, SQLITE_LOCKED, SQLITE_BUSY_SNAPSHOT})

class WriterError(RuntimeError): pass
class ShutdownTimeout(WriterError): pass

_SCHEMA = """
CREATE TABLE IF NOT EXISTS products (
    store_id TEXT NOT NULL, product_id TEXT NOT NULL, name TEXT NOT NULL,
    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
    first_seen_utc TEXT NOT NULL, last_seen_utc TEXT NOT NULL,
    PRIMARY KEY (store_id, product_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS batches (
    batch_id TEXT PRIMARY KEY, store_ids TEXT NOT NULL,
    record_count INTEGER NOT NULL, committed_utc TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS processed_stores (
    store_id TEXT PRIMARY KEY, record_count INTEGER NOT NULL, completed_utc TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS failed_batches (
    batch_id TEXT PRIMARY KEY, reason TEXT NOT NULL,
    payload_json TEXT NOT NULL, created_utc TEXT NOT NULL
);
"""

@dataclass
class _Request:
    kind: str
    future: futures.Future = field(default_factory=futures.Future)
    batch_id: str = ""
    products: tuple[Product, ...] = ()
    complete_store: str | None = None
    keys: tuple[tuple[str, str], ...] = ()

def _resolve(target: futures.Future, value: Any) -> None:
    try:
        if not target.done(): target.set_result(value)
    except futures.InvalidStateError: pass

class PersistenceWriter:
    def __init__(self, db_path: Path, max_retries: int = 4, base_backoff: float = 0.05, close_timeout: float = 30.0) -> None:
        self._db_path = Path(db_path); self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._max_retries = max(1, max_retries); self._base_backoff = base_backoff
        self._close_timeout = close_timeout; self._requests = queue.Queue()
        self._ready = futures.Future(); self._state_lock = threading.Lock(); self._closed = False
        try: self._start()
        except BaseException:
            with self._state_lock: self._closed = True
            self._requests.put(None); self._thread.join(timeout=5.0); raise

    def _start(self) -> None:
        # (Re)start the writer thread. Called at construction and again if a
        # request arrives after aclose() — a closed writer reopens on demand
        # against the same database file instead of failing every later run.
        self._ready  = futures.Future()
        self._thread = threading.Thread(target=self._serve, name="forge-sqlite-writer", daemon=False)
        self._thread.start()
        self._ready.result(timeout=15.0)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None)
        mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        if str(mode).lower() != "wal":
            conn.close(); raise WriterError("wal_unsupported_use_local_path")
        conn.execute("PRAGMA synchronous=EXTRA"); conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON"); conn.executescript(_SCHEMA); return conn

    def _serve(self) -> None:
        conn = None
        try:
            conn = self._connect(); _resolve(self._ready, None)
            while True:
                req = self._requests.get()
                if req is None: break
                if req.future.cancelled(): continue
                try:
                    if req.kind == "write": result = self._write_with_retry(conn, req)
                    elif req.kind == "stats": result = self._stats(conn)
                    elif req.kind == "processed": result = {row[0] for row in conn.execute("SELECT store_id FROM processed_stores")}
                    elif req.kind == "verify": result = self._verify_keys(conn, req.keys)
                    else: raise WriterError("unknown_request")
                except Exception as exc:
                    if req.kind != "write":
                        if not req.future.done(): req.future.set_exception(exc)
                        continue
                    result = Receipt(req.batch_id, "failed", 0, type(exc).__name__)
                _resolve(req.future, result)
        except BaseException as exc:
            if not self._ready.done(): self._ready.set_exception(exc)
            while True:
                try: pending = self._requests.get_nowait()
                except queue.Empty: break
                if pending is not None and not pending.future.done(): pending.future.set_exception(WriterError("writer_thread_stopped"))
        finally:
            if conn is not None:
                try: conn.close()
                except sqlite3.Error: pass

    def _commit_batch(self, conn: sqlite3.Connection, req: _Request) -> Receipt:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        stores = tuple(sorted({p.store_id for p in req.products}))
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute("INSERT INTO batches (batch_id, store_ids, record_count, committed_utc) VALUES (?,?,?,?) ON CONFLICT(batch_id) DO NOTHING", (req.batch_id, json.dumps(stores), len(req.products), now))
            if cur.rowcount == 0:
                conn.execute("COMMIT"); return Receipt(req.batch_id, "duplicate", 0)
            conn.executemany("INSERT INTO products (store_id, product_id, name, price_cents, first_seen_utc, last_seen_utc) VALUES (?,?,?,?,?,?) ON CONFLICT(store_id, product_id) DO UPDATE SET name=excluded.name, price_cents=excluded.price_cents, last_seen_utc=excluded.last_seen_utc", [(p.store_id, p.product_id, p.name, p.price_cents, now, now) for p in req.products])
            if req.complete_store is not None:
                conn.execute("INSERT INTO processed_stores (store_id, record_count, completed_utc) VALUES (?,?,?) ON CONFLICT(store_id) DO UPDATE SET record_count=excluded.record_count, completed_utc=excluded.completed_utc", (req.complete_store, len(req.products), now))
            conn.execute("COMMIT"); return Receipt(req.batch_id, "committed", len(req.products))
        except BaseException:
            try: conn.rollback()
            except sqlite3.Error: pass
            raise

    def _dead_letter(self, conn: sqlite3.Connection, req: _Request, reason: str) -> None:
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO failed_batches (batch_id, reason, payload_json, created_utc) VALUES (?,?,?,?) ON CONFLICT(batch_id) DO UPDATE SET reason=excluded.reason, created_utc=excluded.created_utc", (req.batch_id, reason, json.dumps([asdict(p) for p in req.products]), datetime.now(timezone.utc).isoformat(timespec="seconds")))
            conn.execute("COMMIT")
        except sqlite3.Error:
            try: conn.rollback()
            except sqlite3.Error: pass

    def _write_with_retry(self, conn: sqlite3.Connection, req: _Request) -> Receipt:
        for attempt in range(self._max_retries):
            try: return self._commit_batch(conn, req)
            except sqlite3.Error as exc:
                code = getattr(exc, "sqlite_errorcode", None)
                reason = f"SQLITE_{code}" if isinstance(code, int) else type(exc).__name__
                transient = isinstance(code, int) and code in _TRANSIENT_CODES
                if not transient or attempt == self._max_retries - 1:
                    self._dead_letter(conn, req, reason); return Receipt(req.batch_id, "failed", 0, reason)
                time.sleep(self._base_backoff * (2**attempt) + random.uniform(0.0, self._base_backoff))
        raise WriterError("retry_budget_exhausted")

    def _stats(self, conn): return {"products": conn.execute("SELECT COUNT(*) FROM products").fetchone()[0], "batches": conn.execute("SELECT COUNT(*) FROM batches").fetchone()[0], "failed_batches": conn.execute("SELECT COUNT(*) FROM failed_batches").fetchone()[0], "processed_stores": conn.execute("SELECT COUNT(*) FROM processed_stores").fetchone()[0]}

    def _verify_keys(self, conn, keys):
        total = 0
        for start in range(0, len(keys), 500):
            chunk = keys[start:start+500]; clause = " OR ".join("(store_id=? AND product_id=?)" for _ in chunk)
            params = [v for key in chunk for v in key]
            total += conn.execute(f"SELECT COUNT(*) FROM products WHERE {clause}", params).fetchone()[0]
        return total

    def _enqueue(self, req: _Request) -> futures.Future:
        with self._state_lock:
            if self._closed:
                self._closed = False
                try: self._start()
                except BaseException:
                    self._closed = True; raise WriterError("writer_reopen_failed")
            self._requests.put(req)
        return req.future

    async def submit(self, batch_id, products, complete_store=None):
        return await asyncio.wrap_future(self._enqueue(_Request("write", batch_id=batch_id, products=products, complete_store=complete_store)))
    async def stats(self): return await asyncio.wrap_future(self._enqueue(_Request("stats")))
    async def processed_stores(self): return await asyncio.wrap_future(self._enqueue(_Request("processed")))
    async def verify_keys(self, keys): return await asyncio.wrap_future(self._enqueue(_Request("verify", keys=keys)))
    async def aclose(self):
        with self._state_lock:
            if not self._closed: self._closed = True; self._requests.put(None)
        await asyncio.to_thread(self._thread.join, self._close_timeout)
        if self._thread.is_alive(): raise ShutdownTimeout("writer_thread_did_not_stop")
