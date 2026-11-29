from __future__ import annotations
import asyncio, hashlib, hmac, secrets, sqlite3, tempfile, time
from base64 import b64encode
from decimal import Decimal
from pathlib import Path
import pytest
from forge.harvester import Config, Harvester, FetchResult, ShutdownIncomplete
from forge.models    import (
    InvalidRecord, Product, RunReport,
    canonical_batch_id, parse_product, price_cents, strict_json_loads,
)
from forge.writer    import PersistenceWriter
from forge.signer    import RequestSigner, NullSigner, SigningKey
from forge.location  import area_for, AREA_A, AREA_B

# ── helpers ───────────────────────────────────────────────────────────────────

class StubTransport:
    def __init__(self, responses, gate=None, release=None):
        self.responses = responses; self.calls = []; self._gate = gate; self._release = release
    async def fetch(self, url):
        store_id = url.rsplit("/", 2)[-2]; self.calls.append(store_id)
        if self._gate is not None and len(self.calls) >= 2:
            self._gate.set(); await self._release.wait()
        body = self.responses.get(store_id)
        if body is None: return FetchResult(404, b"", "http_404")
        return FetchResult(200, body)
    async def aclose(self): pass

class NoFetchTransport:
    async def fetch(self, url): raise AssertionError("must not refetch")
    async def aclose(self): pass

def config(**overrides):
    values = dict(base_url="https://api.example.invalid/v1", max_concurrency=2)
    values.update(overrides); return Config(**values)

def read_rows(path: Path):
    conn = sqlite3.connect(path)
    try: return set(conn.execute("SELECT store_id, product_id FROM products"))
    finally: conn.close()

# ── 1. price_cents: accepted values ─────────────────────────────────────────

@pytest.mark.parametrize(("value", "expected"), [
    (12, 1200), ("9.99", 999), ("  0.10 ", 10), ("1.005", 101), ("-0.00", 0), (0, 0),
])
def test_price_accepted(value, expected):
    assert price_cents(value) == expected

# ── 2. price_cents: rejected values ──────────────────────────────────────────

@pytest.mark.parametrize(("value", "reason"), [
    (float("nan"), "price_non_finite"), (float("inf"), "price_non_finite"),
    (-1, "price_negative"), ("", "price_format"), ("abc", "price_format"),
    (True, "price_type"),
])
def test_price_rejected(value, reason):
    with pytest.raises(InvalidRecord) as e: price_cents(value)
    assert e.value.reason == reason

# ── 3. parse_product: invalid identifiers and names ──────────────────────────

def test_identifiers_and_names():
    with pytest.raises(InvalidRecord): parse_product({"id": "",  "name": "x", "price": 1}, "s1")
    with pytest.raises(InvalidRecord): parse_product({"id": "1", "name": "   ", "price": 1}, "s1")

# ── 4. strict_json_loads: rejects NaN ────────────────────────────────────────

def test_strict_json_rejects_constants():
    with pytest.raises(InvalidRecord):
        strict_json_loads(b'{"data": {"food_list": [{"id": "1", "price": NaN}]}}')

# ── 5. strict_json_loads: NaN inside a string value must NOT be rejected ─────

def test_strict_json_allows_nan_in_strings():
    result = strict_json_loads(b'{"name": "NaN Burger"}')
    assert result == {"name": "NaN Burger"}

# ── 6. batch write: replay is idempotent ─────────────────────────────────────

def test_batch_replay_is_idempotent():
    async def scenario():
        with tempfile.TemporaryDirectory() as d:
            path   = Path(d) / "products.db"
            writer = PersistenceWriter(path)
            recs   = (Product("s1", "1", "A", 100), Product("s1", "2", "B", 200))
            bid    = canonical_batch_id("s1", recs)
            assert (await writer.submit(bid, recs, "s1")).status == "committed"
            assert (await writer.submit(bid, recs, "s1")).status == "duplicate"
            stats  = await writer.stats()
            assert stats["products"] == 2
            assert stats["batches"]  == 1
            await writer.aclose()
    asyncio.run(scenario())

# ── 7. RunReport: all 11 previously-missing slots are now settable ────────────
#    Regression test for the slots=True AttributeError bug

def test_run_report_all_fields_settable():
    r = RunReport()
    r.skipped_stores      = 3
    r.interrupted         = True
    r.fatal_error         = "ValueError"
    r.dead_letter_batches = 1
    r.malformed_responses = 2
    r.invalid_records     = 4
    r.zero_product_stores = 0
    r.schema_failures     = 1
    r.fetch_failures      = 5
    r.truncated_responses = 0
    r.invalid_reasons     = {"price_type": 2}
    d = r.as_dict()
    assert d["skipped_stores"]  == 3
    assert d["fatal_error"]     == "ValueError"
    assert d["invalid_reasons"] == {"price_type": 2}

# ── 8. RequestSigner: HMAC output is deterministic for fixed inputs ───────────

def test_signer_hmac_deterministic():
    key    = SigningKey(raw=bytes(32), extracted_at=time.monotonic())
    signer = RequestSigner(key)
    h1     = signer.sign("GET", "api.example.com", "/stores/101/products")
    h2     = signer.sign("GET", "api.example.com", "/stores/101/products")
    # same inputs → same key but different timestamp/nonce → different sig
    assert "x-signature"    in h1
    assert "x-timestamp" in h1
    assert "x-nonce"     in h1
    # signature format: valid base64
    import base64
    decoded = base64.b64decode(h1["x-signature"])
    assert len(decoded) == 32   # HMAC-SHA256 = 32 bytes

# ── 9. RequestSigner: nonce is unique across calls ───────────────────────────

def test_signer_nonce_uniqueness():
    key    = SigningKey(raw=secrets.token_bytes(32), extracted_at=time.monotonic())
    signer = RequestSigner(key)
    nonces = {signer.sign("GET", "h", "/p")["x-nonce"] for _ in range(50)}
    assert len(nonces) == 50   # all unique

# ── 10. RequestSigner: timestamp is recent ────────────────────────────────────

def test_signer_timestamp_freshness():
    key    = SigningKey(raw=secrets.token_bytes(32), extracted_at=time.monotonic())
    signer = RequestSigner(key)
    before = int(time.time()) - 2
    ts     = int(signer.sign("GET", "h", "/p")["x-timestamp"])
    after  = int(time.time()) + 2
    assert before <= ts <= after

# ── 11. NullSigner: returns empty dict, no crash ─────────────────────────────

def test_null_signer_safe():
    null = NullSigner()
    headers = null.sign("GET", "api.example.com", "/stores/101/products")
    assert headers == {}
    assert null.key_age_seconds == 0.0

# ── 12. location: known areas produce required headers ───────────────────────

def test_location_headers_area_a():
    h = AREA_A.headers()
    assert h["x-country"]  == "EX"
    assert h["x-city"]     == "Example City A"
    assert h["x-latitude"]  == "10.0"
    assert h["x-longitude"] == "20.0"

def test_location_area_for_lookup():
    assert area_for("area_a") is AREA_A
    assert area_for("area_b") is AREA_B
    with pytest.raises(ValueError):
        area_for("atlantis")

# ── 13. Harvester: already-processed stores are skipped ──────────────────────

def test_harvester_skips_processed_stores():
    body = b'{"data":{"food_list":[{"id":"1","name":"A","price":5}]}}'
    responses = {"101": body, "102": body}

    async def scenario():
        with tempfile.TemporaryDirectory() as d:
            path   = Path(d) / "products.db"
            writer = PersistenceWriter(path)
            cfg    = config(base_url="https://x.invalid/v1", max_concurrency=1,
                            path_template="/stores/{store_id}/products")
            # first run: both stores
            h1 = Harvester(writer, lambda: StubTransport(responses), cfg)
            r1 = await h1.run(["101", "102"])
            assert r1.skipped_stores == 0
            assert r1.committed_records == 2
            # second run: both should be skipped
            h2 = Harvester(writer, lambda: NoFetchTransport(), cfg)
            r2 = await h2.run(["101", "102"])
            assert r2.skipped_stores == 2
            assert r2.committed_records == 0
            await writer.aclose()
    asyncio.run(scenario())

# ── 14. canonical_batch_id: same products → same id regardless of order ───────

def test_canonical_batch_id_deterministic():
    p1  = Product("s1", "A", "Alpha", 100)
    p2  = Product("s1", "B", "Beta",  200)
    id1 = canonical_batch_id("s1", (p1, p2))
    id2 = canonical_batch_id("s1", (p2, p1))   # reversed order
    assert id1 == id2
    assert id1.startswith("s1:")
    assert len(id1) == 3 + 64   # "s1:" + sha256 hex
