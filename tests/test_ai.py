"""Tests for the Leviathan AI edition (forge/ai/).

All detectors and policies are deterministic: randomness is seeded,
so these tests assert exact behavior, not statistical hopes.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from forge.ai.adaptive_ai import BanditTuner
from forge.ai.anomaly import (
    IsolationScorer,
    detect_failure_spikes,
    detect_price_outliers,
    detect_response_size_anomalies,
    iqr_flags,
    robust_zscore_flags,
    zscore_flags,
)
from forge.ai.insights import analyze_run
from forge.ai.report import (
    NullLLM,
    OpenAICompatibleLLM,
    build_report,
    llm_from_env,
)
from forge.models import Product, RunReport, canonical_batch_id
from forge.writer import PersistenceWriter


def product(store: str, pid: str, price: int) -> Product:
    return Product(store, pid, f"Item {pid}", price)


# ── anomaly: univariate detectors ─────────────────────────────────────────────

def test_zscore_flags_obvious_outlier():
    values = [10.0] * 20 + [100.0]
    assert zscore_flags(values, threshold=3.0) == [20]
    assert zscore_flags([5.0, 5.0, 5.0], threshold=3.0) == []


def test_robust_zscore_flags_outlier():
    values = [100.0, 102.0, 98.0, 101.0, 99.0, 100.0, 5000.0]
    assert robust_zscore_flags(values, threshold=3.5) == [6]


def test_iqr_flags_outlier_and_clean_data():
    values = [float(v) for v in range(1, 21)] + [100.0]
    assert iqr_flags(values) == [20]
    assert iqr_flags([float(v) for v in range(1, 21)]) == []


# ── anomaly: isolation scorer ─────────────────────────────────────────────────

def _cluster(n: int = 24) -> list[tuple[float, float]]:
    return [(float(i % 5) * 0.1, float(i % 3) * 0.1) for i in range(n)]


def test_isolation_scorer_ranks_extreme_point_highest():
    samples = _cluster()
    scorer = IsolationScorer(n_trees=50, subsample=24, seed=42).fit(samples)
    extreme = scorer.score((100.0, 100.0))
    central = scorer.score((0.2, 0.1))
    assert extreme > central
    assert extreme > 0.6


def test_isolation_scorer_is_deterministic():
    samples = _cluster()
    a = IsolationScorer(n_trees=25, seed=7).fit(samples).scores(samples)
    b = IsolationScorer(n_trees=25, seed=7).fit(samples).scores(samples)
    assert a == b


# ── anomaly: domain detectors ─────────────────────────────────────────────────

def test_detect_price_outliers_flags_tampered_price():
    products = [product("s1", str(i), p) for i, p in
                enumerate([1000, 1100, 1050, 950, 1000, 999900], start=1)]
    anomalies = detect_price_outliers(products)
    assert len(anomalies) == 1
    assert anomalies[0].kind == "price_outlier"
    assert anomalies[0].subject == "s1/6"


def test_detect_price_outliers_clean_catalog():
    products = [product("s1", str(i), p) for i, p in
                enumerate([1000, 1050, 980, 1020, 990, 1010], start=1)]
    assert detect_price_outliers(products) == []
    assert detect_price_outliers(products[:3]) == []  # too few records


def test_detect_response_size_anomalies():
    sizes = [1000] * 19 + [50000]
    anomalies = detect_response_size_anomalies(sizes, labels=[f"r{i}" for i in range(20)])
    assert len(anomalies) == 1
    assert anomalies[0].kind == "response_size"
    assert anomalies[0].subject == "r19"


def test_detect_failure_spikes():
    attempts = {"a": 40, "b": 40, "c": 20}
    failures = {"a": 2, "b": 2, "c": 16}
    anomalies = detect_failure_spikes(attempts, failures)
    assert [a.subject for a in anomalies] == ["c"]
    assert anomalies[0].kind == "failure_spike"
    # uniform failure rate → no spike
    assert detect_failure_spikes({"a": 10, "b": 10}, {"a": 5, "b": 5}) == []


# ── insights engine ───────────────────────────────────────────────────────────

def test_analyze_run_clean_report_single_info_finding():
    findings = analyze_run(RunReport(verification="VERIFIED"))
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert findings[0].id == "LEV-001"
    assert "No significant issues" in findings[0].title


def test_analyze_run_ranking_and_ids():
    report = RunReport(
        verification="PARTIAL", fatal_error="Boom",
        truncated_responses=3, failed_batches=1,
    )
    findings = analyze_run(report)
    assert findings[0].severity == "high"
    assert [f.id for f in findings] == [f"LEV-{i:03d}" for i in range(1, len(findings) + 1)]
    ranks = [{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[f.severity]
             for f in findings]
    assert ranks == sorted(ranks)


def test_analyze_run_unsigned_endpoints_signal_is_high():
    findings = analyze_run(
        RunReport(verification="VERIFIED"),
        signals={"unsigned_endpoints": 3},
    )
    top = findings[0]
    assert top.severity == "high"
    assert top.cvss == 7.5
    assert top.evidence["unsigned_endpoints"] == 3


def test_analyze_run_price_anomaly_becomes_finding():
    products = [product("s1", str(i), p) for i, p in
                enumerate([1000, 1100, 1050, 950, 1000, 999900], start=1)]
    anomalies = detect_price_outliers(products)
    findings = analyze_run(
        RunReport(verification="VERIFIED"),
        products=products, anomalies=anomalies,
    )
    match = [f for f in findings if f.category == "data-integrity"]
    assert len(match) == 1
    assert match[0].severity == "medium"
    assert match[0].evidence["subjects"] == ["s1/6"]


# ── report generator + LLM hook ───────────────────────────────────────────────

def _sample_findings():
    report = RunReport(
        verification="PARTIAL", committed_records=120, unique_products=118,
        truncated_responses=2, fetch_failures=4,
    )
    return report, analyze_run(report)


def test_build_report_structure():
    report, findings = _sample_findings()
    md = build_report(
        run_report=report, findings=findings,
        generated_at="2026-01-01T00:00:00+00:00",
    )
    assert "# Security Assessment Report" in md
    assert "## Executive Summary" in md
    assert "## Findings Summary" in md
    assert "## Detailed Findings" in md
    assert "## Methodology" in md
    assert "## Remediation Roadmap" in md
    assert "2026-01-01T00:00:00+00:00" in md
    assert "LEV-001" in md
    # offline by default: no LLM narrative section
    assert "LLM-assisted" not in md


def test_build_report_uses_llm_narrative_when_available():
    class FakeLLM:
        def narrative(self, context: str):
            return "FAKE NARRATIVE TEXT"

    report, findings = _sample_findings()
    md = build_report(run_report=report, findings=findings, llm=FakeLLM())
    assert "FAKE NARRATIVE TEXT" in md
    assert "LLM-assisted" in md


def test_llm_from_env_defaults_to_null(monkeypatch):
    monkeypatch.delenv("LEVIATHAN_LLM_API_KEY", raising=False)
    client = llm_from_env()
    assert isinstance(client, NullLLM)
    assert client.narrative("anything") is None


def test_llm_from_env_activates_with_key(monkeypatch):
    monkeypatch.setenv("LEVIATHAN_LLM_API_KEY", "test-key-not-a-real-secret")
    client = llm_from_env()
    assert isinstance(client, OpenAICompatibleLLM)
    with pytest.raises(ValueError):
        OpenAICompatibleLLM(api_key="")


# ── bandit tuner ──────────────────────────────────────────────────────────────

def test_bandit_ucb_learns_best_concurrency():
    tuner = BanditTuner(concurrency_arms=(1, 2), retry_arms=(1, 2))
    for _ in range(30):
        tuner.record_outcome("s1", success=True, concurrency=1)
    for _ in range(30):
        tuner.record_outcome("s1", success=False, concurrency=2)
    assert tuner.suggest_concurrency("s1") == 1
    stats = tuner.stats("s1")["concurrency"]
    assert stats[1]["pulls"] == 30
    assert stats[1]["mean_reward"] == 1.0
    assert stats[2]["mean_reward"] == 0.0


def test_bandit_global_fallback_for_unknown_store():
    tuner = BanditTuner(concurrency_arms=(1, 2), retry_arms=(1, 2))
    for _ in range(30):
        tuner.record_outcome("known", success=True, concurrency=1, retries=1)
        tuner.record_outcome("known", success=False, concurrency=2, retries=2)
    assert tuner.suggest_concurrency("never-seen") == 1
    assert tuner.suggest_retries("never-seen") == 1


def test_bandit_epsilon_greedy_is_deterministic():
    def run_sequence() -> list[tuple[int, int]]:
        tuner = BanditTuner(strategy="epsilon_greedy", epsilon=0.3, seed=7)
        out = []
        for i in range(25):
            pair = tuner.suggest("s1")
            out.append(pair)
            tuner.record_outcome("s1", success=(i % 3 != 0),
                                 concurrency=pair[0], retries=pair[1])
        return out

    assert run_sequence() == run_sequence()


def test_bandit_rejects_unknown_strategy():
    with pytest.raises(ValueError):
        BanditTuner(strategy="thompson")


# ── CLI wiring ────────────────────────────────────────────────────────────────

def test_generate_ai_report_writes_markdown(tmp_path: Path):
    from forge.cli import generate_ai_report

    async def scenario():
        writer = PersistenceWriter(tmp_path / "products.db")
        recs = tuple(
            product("s1", str(i), p)
            for i, p in enumerate([1000, 1100, 1050, 950, 1000, 999900], start=1)
        )
        await writer.submit(canonical_batch_id("s1", recs), recs, "s1")
        await writer.aclose()

    asyncio.run(scenario())
    report = RunReport(committed_records=6, unique_products=6,
                       verification="VERIFIED")
    out = tmp_path / "ai-report.md"
    written = generate_ai_report(report, tmp_path / "products.db", out,
                                 signer_name="RequestSigner")
    assert written == out
    text = out.read_text(encoding="utf-8")
    assert "Security Assessment Report" in text
    assert "Price anomalies" in text
