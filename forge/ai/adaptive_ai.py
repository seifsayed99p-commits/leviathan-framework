"""Bandit-style adaptive tuning of concurrency and retry budgets.

Where :mod:`forge.adaptive` reacts to rate-limit signals with a fixed
halving rule, this module *learns*: each candidate concurrency level
and retry budget is a bandit arm, outcomes (success/failure) are fed
back per store, and a UCB1 (default) or epsilon-greedy policy picks
the next configuration to try.

Pure Python, no dependencies, fully deterministic for a fixed seed —
exploration randomness comes from a private ``random.Random``.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

DEFAULT_CONCURRENCY_ARMS: tuple[int, ...] = (1, 2, 3, 4, 6, 8)
DEFAULT_RETRY_ARMS: tuple[int, ...] = (1, 2, 3, 5)

_GLOBAL = "__global__"


@dataclass
class _ArmStats:
    pulls: int = 0
    reward: float = 0.0

    @property
    def mean(self) -> float:
        return self.reward / self.pulls if self.pulls else 0.0


@dataclass
class _Bandit:
    """One multi-armed bandit over a fixed set of integer arms."""

    arms: tuple[int, ...]
    stats: dict[int, _ArmStats] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for arm in self.arms:
            self.stats.setdefault(arm, _ArmStats())

    @property
    def total_pulls(self) -> int:
        return sum(s.pulls for s in self.stats.values())

    def update(self, arm: int, reward: float) -> None:
        if arm not in self.stats:
            self.stats[arm] = _ArmStats()
        self.stats[arm].pulls += 1
        self.stats[arm].reward += reward

    def ucb_pick(self) -> int:
        total = self.total_pulls
        # explore untried arms first, in arm order (deterministic)
        for arm in self.arms:
            if self.stats[arm].pulls == 0:
                return arm
        best_arm, best_score = self.arms[0], float("-inf")
        for arm in self.arms:
            s = self.stats[arm]
            score = s.mean + math.sqrt(2.0 * math.log(total) / s.pulls)
            if score > best_score:
                best_arm, best_score = arm, score
        return best_arm

    def greedy_pick(self, rng: random.Random, epsilon: float) -> int:
        if rng.random() < epsilon:
            return self.arms[rng.randrange(len(self.arms))]
        best_arm, best_mean = self.arms[0], float("-inf")
        for arm in self.arms:
            mean = self.stats[arm].mean
            if mean > best_mean:
                best_arm, best_mean = arm, mean
        return best_arm


class BanditTuner:
    """Learns per-store concurrency and retry settings from outcomes.

    Usage::

        tuner = BanditTuner()
        conc = tuner.suggest_concurrency("store-101")
        retries = tuner.suggest_retries("store-101")
        # ... perform the fetch with those settings ...
        tuner.record_outcome("store-101", success=True,
                             concurrency=conc, retries=retries)

    Suggestions for a store with no history fall back to the global
    bandit, which aggregates every store's outcomes.
    """

    def __init__(
        self,
        concurrency_arms: tuple[int, ...] = DEFAULT_CONCURRENCY_ARMS,
        retry_arms: tuple[int, ...] = DEFAULT_RETRY_ARMS,
        *,
        strategy: str = "ucb1",
        epsilon: float = 0.1,
        seed: int = 0,
    ) -> None:
        if strategy not in ("ucb1", "epsilon_greedy"):
            raise ValueError(f"unknown_strategy:{strategy}")
        if not concurrency_arms or not retry_arms:
            raise ValueError("arms_must_be_nonempty")
        self._conc_arms = tuple(sorted(set(concurrency_arms)))
        self._retry_arms = tuple(sorted(set(retry_arms)))
        self._strategy = strategy
        self._epsilon = epsilon
        self._rng = random.Random(seed)
        self._conc: dict[str, _Bandit] = {}
        self._retry: dict[str, _Bandit] = {}

    # ── internal ─────────────────────────────────────────────────────────
    def _bandit(self, table: dict[str, _Bandit], arms: tuple[int, ...],
                store_id: str | None, *, create: bool) -> _Bandit:
        key = store_id if store_id is not None else _GLOBAL
        bandit = table.get(key)
        if bandit is None:
            bandit = _Bandit(arms=arms)
            if create:
                table[key] = bandit
        return bandit

    def _pick(self, table: dict[str, _Bandit], arms: tuple[int, ...],
              store_id: str | None) -> int:
        # prefer the store's own bandit once it has data; else global
        if store_id is not None:
            own = table.get(store_id)
            if own is not None and own.total_pulls > 0:
                return self._choose(own)
        return self._choose(self._bandit(table, arms, None, create=True))

    def _choose(self, bandit: _Bandit) -> int:
        if self._strategy == "epsilon_greedy":
            return bandit.greedy_pick(self._rng, self._epsilon)
        return bandit.ucb_pick()

    # ── public API ───────────────────────────────────────────────────────
    def suggest_concurrency(self, store_id: str | None = None) -> int:
        """Next concurrency level to try for ``store_id`` (or globally)."""
        return self._pick(self._conc, self._conc_arms, store_id)

    def suggest_retries(self, store_id: str | None = None) -> int:
        """Next retry budget (max attempts) to try for ``store_id``."""
        return self._pick(self._retry, self._retry_arms, store_id)

    def suggest(self, store_id: str | None = None) -> tuple[int, int]:
        """(concurrency, retries) pair for ``store_id``."""
        return (self.suggest_concurrency(store_id),
                self.suggest_retries(store_id))

    def record_outcome(
        self,
        store_id: str | None,
        *,
        success: bool,
        concurrency: int | None = None,
        retries: int | None = None,
        reward: float | None = None,
    ) -> None:
        """Feed back the outcome of an attempt.

        ``reward`` defaults to 1.0 for success and 0.0 for failure;
        pass an explicit value in [0, 1] for partial credit (e.g. a
        truncated-but-usable response). Updates both the store's own
        bandit and the global aggregate.
        """
        value = reward if reward is not None else (1.0 if success else 0.0)
        value = min(1.0, max(0.0, float(value)))
        keys = [_GLOBAL] if store_id is None else [store_id, _GLOBAL]
        for key in keys:
            if concurrency is not None:
                self._bandit(self._conc, self._conc_arms, key,
                             create=True).update(concurrency, value)
            if retries is not None:
                self._bandit(self._retry, self._retry_arms, key,
                             create=True).update(retries, value)

    def stats(self, store_id: str | None = None) -> dict[str, dict[int, dict[str, float]]]:
        """Snapshot of learned arm statistics (for reporting/debugging)."""
        def snap(table: dict[str, _Bandit], arms: tuple[int, ...]) -> dict[int, dict[str, float]]:
            bandit = self._bandit(table, arms, store_id, create=False)
            return {
                arm: {"pulls": bandit.stats[arm].pulls,
                      "mean_reward": round(bandit.stats[arm].mean, 4)}
                for arm in arms
            }

        return {
            "concurrency": snap(self._conc, self._conc_arms),
            "retries": snap(self._retry, self._retry_arms),
        }
