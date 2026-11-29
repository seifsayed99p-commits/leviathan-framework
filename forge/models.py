from __future__ import annotations
import hashlib, json, math, re, unicodedata
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP, localcontext
from typing import Any

MAX_PRICE_UNITS = 1_000_000_000
_CENT = Decimal("0.01")
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_PRICE_RE = re.compile(r"(?P<sign>[+-]?)(?P<mant>\d+(?:\.\d*)?|\.\d+)(?:[eE](?P<exp>[+-]?\d{1,6}))?")

class InvalidRecord(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason); self.reason = reason

@dataclass(frozen=True, slots=True)
class Product:
    store_id: str; product_id: str; name: str; price_cents: int

@dataclass(frozen=True, slots=True)
class Batch:
    batch_id: str; store_id: str; products: tuple[Product, ...]; complete_store: bool

@dataclass(frozen=True, slots=True)
class Receipt:
    batch_id: str; status: str; records: int; error_code: str | None = None

@dataclass(slots=True)
class RunReport:
    # core counters
    accepted_records:   int  = 0
    committed_records:  int  = 0
    duplicate_batches:  int  = 0
    failed_batches:     int  = 0
    unacknowledged:     int  = 0
    unique_products:    int  = 0
    missing_keys:       int  = 0
    verification:       str  = "PARTIAL"
    # FIX: fields assigned in harvester._run_body — missing caused AttributeError on slots=True
    skipped_stores:     int  = 0
    interrupted:        bool = False
    fatal_error:        str | None = None
    dead_letter_batches: int = 0
    malformed_responses: int = 0
    invalid_records:    int  = 0
    zero_product_stores: int = 0
    schema_failures:    int  = 0
    fetch_failures:     int  = 0
    truncated_responses: int = 0
    invalid_reasons:    dict = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

def identifier(value: Any, label: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise InvalidRecord(f"{label}_type")
    text = str(value).strip()
    if not text or _ID_RE.fullmatch(text) is None:
        raise InvalidRecord(f"{label}_format")
    return text

def price_cents(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        raise InvalidRecord("price_type")
    if isinstance(value, int):
        if value < 0: raise InvalidRecord("price_negative")
        if abs(value) > MAX_PRICE_UNITS: raise InvalidRecord("price_range")
        return value * 100
    if isinstance(value, float):
        if not math.isfinite(value): raise InvalidRecord("price_non_finite")
        text = repr(value)
    elif isinstance(value, Decimal):
        if not value.is_finite(): raise InvalidRecord("price_non_finite")
        text = str(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text or len(text) > 40: raise InvalidRecord("price_format")
    else:
        raise InvalidRecord("price_type")

    match = _PRICE_RE.fullmatch(text)
    if match is None: raise InvalidRecord("price_format")
    exponent = int(match.group("exp") or "0")
    if abs(exponent) > 12: raise InvalidRecord("price_exponent")

    try:
        with localcontext() as context:
            context.prec = 60
            amount = Decimal((match.group("sign") or "") + match.group("mant"))
            amount = amount.scaleb(exponent)
            if not amount.is_finite(): raise InvalidRecord("price_non_finite")
            if amount < 0: raise InvalidRecord("price_negative")
            if amount > MAX_PRICE_UNITS: raise InvalidRecord("price_range")
            rounded = amount.quantize(_CENT, rounding=ROUND_HALF_UP)
            if rounded == 0 and amount > 0: raise InvalidRecord("price_sub_cent")
            cents = int(rounded * 100)
    except (InvalidOperation, ArithmeticError, ValueError):
        raise InvalidRecord("price_parse") from None
    if not 0 <= cents <= MAX_PRICE_UNITS * 100:
        raise InvalidRecord("price_range")
    return cents

def parse_product(raw: Any, store_id: str) -> Product:
    if not isinstance(raw, Mapping): raise InvalidRecord("record_type")
    store      = identifier(store_id, "store_id")
    product_id = identifier(raw.get("id"), "product_id")
    name = raw.get("name")
    if not isinstance(name, str): raise InvalidRecord("name_type")
    name = " ".join(name.split())
    if not name or len(name) > 512: raise InvalidRecord("name_format")
    if any(unicodedata.category(char).startswith("C") for char in name):
        raise InvalidRecord("name_control_char")
    return Product(store, product_id, name, price_cents(raw.get("price")))

# ── strict JSON loading ───────────────────────────────────────────────────────

def _reject_constant(token: str) -> None:
    raise InvalidRecord(f"json_constant_{token}")

def _check_nonfinite(obj: Any, depth: int = 0) -> None:
    """Post-decode walk — fallback for Python 3.13+ where parse_constant is removed."""
    if depth > 100:
        return
    if isinstance(obj, float) and not math.isfinite(obj):
        raise InvalidRecord("json_constant_nan_inf")
    elif isinstance(obj, dict):
        for v in obj.values():
            _check_nonfinite(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_nonfinite(v, depth + 1)

def strict_json_loads(body: bytes) -> Any:
    # FIX: parse_constant deprecated 3.1, removed 3.13+
    # Primary path: works on 3.11 / 3.12
    # Fallback: decode then walk result — safe on 3.13+
    try:
        return json.loads(body, parse_constant=_reject_constant)
    except TypeError:
        result = json.loads(body)
        _check_nonfinite(result)
        return result

def canonical_batch_id(store_id: str, products: tuple[Product, ...]) -> str:
    ordered = sorted(products, key=lambda item: (item.store_id, item.product_id))
    payload = json.dumps(
        [[p.store_id, p.product_id, p.name, p.price_cents] for p in ordered],
        ensure_ascii=True, separators=(",", ":"),
    )
    return f"{store_id}:{hashlib.sha256(payload.encode('utf-8')).hexdigest()}"
