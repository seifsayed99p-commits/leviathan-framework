"""Statistical anomaly detection for collected records and run metrics.

Pure-stdlib detectors used by the Leviathan AI edition:

- z-score and robust (median/MAD) z-score detectors
- IQR (Tukey fence) detector
- a compact isolation-forest-style scorer (random isolation trees,
  average-path-length scoring) for multivariate samples

Everything is deterministic: all randomness flows through a seeded
``random.Random`` instance, so identical inputs always produce
identical outputs — a hard requirement for reproducible assessments.
"""
from __future__ import annotations

import math
import random
from collections.abc import Sequence
from dataclasses import dataclass
from statistics import median

from ..models import Product

_EULER_GAMMA = 0.5772156649015329


@dataclass(frozen=True, slots=True)
class Anomaly:
    """One flagged observation.

    ``score`` is detector-specific (higher = more anomalous): a robust
    z-score for price outliers, a rate ratio for failure spikes, and a
    0..1 isolation score for the isolation detector.
    """

    kind: str      # "price_outlier" | "response_size" | "failure_spike" | "isolation"
    subject: str   # product_id, store_id, or sample label
    score: float
    detail: str


# ── basic statistics helpers ──────────────────────────────────────────────────

def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values)


def _pstdev(values: Sequence[float], mean: float) -> float:
    return math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))


def _quantile(sorted_values: Sequence[float], q: float) -> float:
    """Linear-interpolation quantile of an already-sorted sequence."""
    if not sorted_values:
        raise ValueError("quantile_of_empty")
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    pos = q * (len(sorted_values) - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = pos - lo
    return float(sorted_values[lo]) * (1.0 - frac) + float(sorted_values[hi]) * frac


# ── univariate detectors (return indices into the input) ─────────────────────

def zscore_flags(values: Sequence[float], threshold: float = 3.0) -> list[int]:
    """Indices whose |z-score| (population std) meets/exceeds ``threshold``."""
    if len(values) < 3:
        return []
    mean = _mean(values)
    std = _pstdev(values, mean)
    if std == 0.0:
        return []
    return [i for i, v in enumerate(values) if abs((v - mean) / std) >= threshold]


def robust_zscore_flags(values: Sequence[float], threshold: float = 3.5) -> list[int]:
    """Indices flagged by the modified z-score (median / MAD x 0.6745).

    Robust to the outliers themselves, unlike the classic z-score, so it
    is the default detector for prices and other heavy-tailed metrics.
    """
    if len(values) < 4:
        return []
    med = median(values)
    mad = median([abs(v - med) for v in values])
    if mad == 0.0:
        return []
    return [
        i for i, v in enumerate(values)
        if abs(0.6745 * (v - med) / mad) >= threshold
    ]


def iqr_flags(values: Sequence[float], k: float = 1.5) -> list[int]:
    """Indices outside the Tukey fences [Q1 - k*IQR, Q3 + k*IQR]."""
    if len(values) < 4:
        return []
    ordered = sorted(values)
    q1 = _quantile(ordered, 0.25)
    q3 = _quantile(ordered, 0.75)
    iqr = q3 - q1
    if iqr == 0.0:
        return []
    lo, hi = q1 - k * iqr, q3 + k * iqr
    return [i for i, v in enumerate(values) if v < lo or v > hi]


# ── isolation-style scorer (multivariate) ────────────────────────────────────

def _avg_path_correction(n: int) -> float:
    """c(n): expected path length of an unsuccessful BST search over n points."""
    if n <= 1:
        return 0.0
    return 2.0 * (math.log(n - 1) + _EULER_GAMMA) - 2.0 * (n - 1) / n


class _Node:
    __slots__ = ("feature", "split", "left", "right", "size")

    def __init__(self, size: int) -> None:
        self.feature = -1
        self.split = 0.0
        self.left: _Node | None = None
        self.right: _Node | None = None
        self.size = size


class IsolationScorer:
    """Compact isolation-forest-style anomaly scorer (pure Python).

    Builds ``n_trees`` random isolation trees over a subsample of the
    fitted data. A sample's score is ``2 ** (-E[path] / c(subsample))``:
    near 1.0 = isolated quickly = anomalous; near 0.5 = average.
    Deterministic for a fixed ``seed``.
    """

    def __init__(self, n_trees: int = 50, subsample: int = 64, seed: int = 0) -> None:
        if n_trees < 1:
            raise ValueError("n_trees_must_be_positive")
        self._n_trees = n_trees
        self._subsample = max(2, subsample)
        self._rng = random.Random(seed)
        self._trees: list[_Node] = []
        self._dims = 0
        self._sample_size = 0

    def fit(self, samples: Sequence[Sequence[float]]) -> "IsolationScorer":
        if len(samples) < 2:
            raise ValueError("need_at_least_2_samples")
        dims = len(samples[0])
        if dims == 0 or any(len(s) != dims for s in samples):
            raise ValueError("inconsistent_sample_dimensions")
        self._dims = dims
        take = min(self._subsample, len(samples))
        self._sample_size = take
        depth_limit = math.ceil(math.log2(take)) if take > 1 else 0
        self._trees = []
        for _ in range(self._n_trees):
            subset = self._rng.sample(list(samples), take)
            self._trees.append(self._build(subset, 0, depth_limit))
        return self

    def _build(self, points: list[Sequence[float]], depth: int, limit: int) -> _Node:
        node = _Node(size=len(points))
        if len(points) <= 1 or depth >= limit:
            return node
        candidates = []
        for f in range(self._dims):
            lo = min(p[f] for p in points)
            hi = max(p[f] for p in points)
            if hi > lo:
                candidates.append((f, lo, hi))
        if not candidates:
            return node
        feature, lo, hi = candidates[self._rng.randrange(len(candidates))]
        split = lo + self._rng.random() * (hi - lo)
        left = [p for p in points if p[feature] < split]
        right = [p for p in points if p[feature] >= split]
        if not left or not right:
            return node
        node.feature = feature
        node.split = split
        node.left = self._build(left, depth + 1, limit)
        node.right = self._build(right, depth + 1, limit)
        return node

    def _path_length(self, node: _Node, sample: Sequence[float], depth: int) -> float:
        if node.left is None or node.right is None:
            return depth + _avg_path_correction(node.size)
        nxt = node.left if sample[node.feature] < node.split else node.right
        return self._path_length(nxt, sample, depth + 1)

    def score(self, sample: Sequence[float]) -> float:
        if not self._trees:
            raise ValueError("scorer_not_fitted")
        avg = sum(self._path_length(t, sample, 0) for t in self._trees) / len(self._trees)
        c = _avg_path_correction(self._sample_size)
        if c == 0.0:
            return 0.5
        return 2.0 ** (-avg / c)

    def scores(self, samples: Sequence[Sequence[float]]) -> list[float]:
        return [self.score(s) for s in samples]


def isolation_flags(
    samples: Sequence[Sequence[float]],
    threshold: float = 0.6,
    *,
    seed: int = 0,
    n_trees: int = 50,
) -> list[int]:
    """Indices whose isolation score meets/exceeds ``threshold``."""
    if len(samples) < 4:
        return []
    scorer = IsolationScorer(n_trees=n_trees, subsample=min(64, len(samples)), seed=seed)
    scorer.fit(samples)
    return [i for i, s in enumerate(scorer.scores(samples)) if s >= threshold]


# ── domain detectors over framework data ─────────────────────────────────────

def detect_price_outliers(
    products: Sequence[Product],
    threshold: float = 3.5,
) -> list[Anomaly]:
    """Flag products whose price is a robust-z-score outlier.

    Prices are compared within their store when the store has enough
    records (>= 4); otherwise the record joins the global pool. A product
    is flagged if either its store-level or the global detector fires.
    """
    if len(products) < 4:
        return []
    by_store: dict[str, list[int]] = {}
    for idx, p in enumerate(products):
        by_store.setdefault(p.store_id, []).append(idx)

    flagged: dict[int, tuple[float, str]] = {}

    def _record(indices: list[int], scope: str) -> None:
        prices = [float(products[i].price_cents) for i in indices]
        med = median(prices)
        mad = median([abs(v - med) for v in prices]) or 1.0
        for local_i in robust_zscore_flags(prices, threshold):
            gi = indices[local_i]
            score = abs(0.6745 * (prices[local_i] - med) / mad)
            prev = flagged.get(gi)
            if prev is None or score > prev[0]:
                flagged[gi] = (score, scope)

    for store_id, indices in by_store.items():
        if len(indices) >= 4:
            _record(indices, f"store {store_id}")
    _record(list(range(len(products))), "all stores")

    out = []
    for gi, (score, scope) in sorted(flagged.items()):
        p = products[gi]
        out.append(Anomaly(
            kind="price_outlier",
            subject=f"{p.store_id}/{p.product_id}",
            score=round(score, 3),
            detail=(
                f"price {p.price_cents} cents is a statistical outlier "
                f"within {scope} (robust z={score:.2f}); product '{p.name}'"
            ),
        ))
    return out


def detect_response_size_anomalies(
    sizes: Sequence[int],
    threshold: float = 3.0,
    *,
    labels: Sequence[str] | None = None,
) -> list[Anomaly]:
    """Flag response bodies whose byte size is a z-score outlier."""
    if len(sizes) < 4:
        return []
    values = [float(s) for s in sizes]
    mean = _mean(values)
    std = _pstdev(values, mean)
    if std == 0.0:
        return []
    out = []
    for i in zscore_flags(values, threshold):
        subject = labels[i] if labels is not None else f"response[{i}]"
        out.append(Anomaly(
            kind="response_size",
            subject=str(subject),
            score=round(abs((values[i] - mean) / std), 3),
            detail=(
                f"response size {sizes[i]} bytes vs mean {mean:.0f} "
                f"(z={abs((values[i] - mean) / std):.2f})"
            ),
        ))
    return out


def detect_failure_spikes(
    attempts: dict[str, int],
    failures: dict[str, int],
    *,
    min_attempts: int = 5,
    min_rate: float = 0.25,
    spike_ratio: float = 2.0,
) -> list[Anomaly]:
    """Flag stores whose failure rate spikes vs. the run-wide rate.

    A store is flagged when it has at least ``min_attempts`` attempts,
    its failure rate is at least ``min_rate``, and that rate is at least
    ``spike_ratio`` times the global failure rate.
    """
    total_attempts = sum(attempts.values())
    total_failures = sum(failures.get(s, 0) for s in attempts)
    if total_attempts == 0:
        return []
    global_rate = total_failures / total_attempts
    out = []
    for store_id in sorted(attempts):
        n = attempts[store_id]
        if n < min_attempts:
            continue
        rate = failures.get(store_id, 0) / n
        if rate < min_rate:
            continue
        if global_rate > 0 and rate < spike_ratio * global_rate:
            continue
        ratio = rate / global_rate if global_rate > 0 else float("inf")
        out.append(Anomaly(
            kind="failure_spike",
            subject=store_id,
            score=round(ratio, 3) if math.isfinite(ratio) else 999.0,
            detail=(
                f"store failure rate {rate:.0%} over {n} attempts vs "
                f"run-wide {global_rate:.0%}"
            ),
        ))
    return out
