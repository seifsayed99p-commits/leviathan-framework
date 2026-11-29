"""Leviathan AI — analysis layer for the Leviathan framework.

Pure-stdlib machine intelligence for authorized security assessments:

- :mod:`forge.ai.anomaly` — statistical anomaly detection
  (z-score, robust MAD z-score, IQR fences, isolation-style scoring)
- :mod:`forge.ai.insights` — severity-ranked findings engine
- :mod:`forge.ai.report` — professional Markdown assessment reports
  with an optional, opt-in LLM narrative hook
- :mod:`forge.ai.adaptive_ai` — bandit-style (UCB1 / epsilon-greedy)
  concurrency and retry tuning learned from run outcomes
"""
from __future__ import annotations

from .adaptive_ai import BanditTuner
from .anomaly import (
    Anomaly,
    IsolationScorer,
    detect_failure_spikes,
    detect_price_outliers,
    detect_response_size_anomalies,
    iqr_flags,
    isolation_flags,
    robust_zscore_flags,
    zscore_flags,
)
from .insights import Finding, analyze_run
from .report import (
    LLMClient,
    NullLLM,
    OpenAICompatibleLLM,
    build_report,
    llm_from_env,
)

__all__ = [
    "Anomaly",
    "BanditTuner",
    "Finding",
    "IsolationScorer",
    "LLMClient",
    "NullLLM",
    "OpenAICompatibleLLM",
    "analyze_run",
    "build_report",
    "detect_failure_spikes",
    "detect_price_outliers",
    "detect_response_size_anomalies",
    "iqr_flags",
    "isolation_flags",
    "llm_from_env",
    "robust_zscore_flags",
    "zscore_flags",
]
