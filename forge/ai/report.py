"""Professional security-assessment report generator.

Renders the insights engine's findings plus run statistics into a
polished Markdown report: executive summary, findings table with
CVSS-style scores, detailed findings, anomaly results, methodology,
and a prioritized remediation roadmap.

LLM assistance is *optional* and strictly opt-in:

- :class:`NullLLM` (the default) never calls the network; the report
  uses a deterministic, template-based executive summary.
- :class:`OpenAICompatibleLLM` talks to any OpenAI-compatible
  ``/chat/completions`` endpoint using only the stdlib, and is only
  constructed when the ``LEVIATHAN_LLM_API_KEY`` environment variable
  is set (see :func:`llm_from_env`). No key is ever hardcoded, and any
  LLM failure silently falls back to the template summary.
"""
from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, Protocol, runtime_checkable

from ..models import RunReport
from .anomaly import Anomaly
from .insights import SEVERITY_ORDER, Finding

ENGINE_NAME = "Leviathan AI"
ENGINE_VERSION = "1.1.0"

ENV_API_KEY = "LEVIATHAN_LLM_API_KEY"
ENV_BASE_URL = "LEVIATHAN_LLM_BASE_URL"
ENV_MODEL = "LEVIATHAN_LLM_MODEL"
DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"


# ── LLM hook ──────────────────────────────────────────────────────────────────

@runtime_checkable
class LLMClient(Protocol):
    """Anything that can turn report context into a short narrative.

    Returning ``None`` means "no narrative available" — the caller
    falls back to the deterministic template summary.
    """

    def narrative(self, context: str) -> str | None: ...


class NullLLM:
    """Offline default: no network, no narrative. Always available."""

    def narrative(self, context: str) -> str | None:
        return None


class OpenAICompatibleLLM:
    """Minimal OpenAI-compatible chat client (stdlib ``urllib`` only).

    Construct via :func:`llm_from_env`; the API key comes from the
    environment, never from source code.
    """

    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        timeout: float = 30.0,
    ) -> None:
        if not api_key:
            raise ValueError("api_key_required")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout = timeout

    def narrative(self, context: str) -> str | None:
        payload = {
            "model": self._model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a security-assessment report writer. "
                        "Summarize the supplied findings in 3-5 sentences "
                        "of plain, professional prose for an executive "
                        "audience. Do not invent facts beyond the context."
                    ),
                },
                {"role": "user", "content": context},
            ],
            "temperature": 0.2,
        }
        req = urllib.request.Request(
            f"{self._base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            text = body["choices"][0]["message"]["content"].strip()
            return text or None
        except Exception:
            return None  # LLM is an enhancement, never a dependency


def llm_from_env() -> LLMClient:
    """Return an LLM client based on the environment.

    Activates :class:`OpenAICompatibleLLM` only when
    ``LEVIATHAN_LLM_API_KEY`` is set; otherwise returns :class:`NullLLM`.
    Optional overrides: ``LEVIATHAN_LLM_BASE_URL``, ``LEVIATHAN_LLM_MODEL``.
    """
    key = os.environ.get(ENV_API_KEY, "").strip()
    if not key:
        return NullLLM()
    return OpenAICompatibleLLM(
        api_key=key,
        base_url=os.environ.get(ENV_BASE_URL, DEFAULT_BASE_URL),
        model=os.environ.get(ENV_MODEL, DEFAULT_MODEL),
    )


# ── report rendering ──────────────────────────────────────────────────────────

def _severity_counts(findings: Sequence[Finding]) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    return counts


def _template_summary(report: RunReport, findings: Sequence[Finding]) -> str:
    counts = _severity_counts(findings)
    parts = [
        f"The assessment run committed {report.committed_records} records "
        f"({report.unique_products} unique products) and finished with "
        f"verification status {report.verification}.",
        f"The insights engine produced {len(findings)} finding(s): "
        f"{counts['critical']} critical, {counts['high']} high, "
        f"{counts['medium']} medium, {counts['low']} low, "
        f"{counts['info']} informational.",
    ]
    top = next((f for f in findings if f.severity not in ("info",)), None)
    if top is not None:
        parts.append(
            f"The most significant issue is \"{top.title}\" "
            f"({top.severity}, CVSS {top.cvss:.1f})."
        )
    else:
        parts.append("No finding above informational severity was raised.")
    return " ".join(parts)


def _evidence_cell(finding: Finding) -> str:
    if not finding.evidence:
        return "—"
    bits = []
    for key, value in list(finding.evidence.items())[:3]:
        text = str(value)
        if len(text) > 40:
            text = text[:37] + "..."
        bits.append(f"{key}={text}")
    return ", ".join(bits).replace("|", "/")


_STAT_ROWS: tuple[tuple[str, str], ...] = (
    ("Accepted records", "accepted_records"),
    ("Committed records", "committed_records"),
    ("Unique products", "unique_products"),
    ("Duplicate batches (idempotent replays)", "duplicate_batches"),
    ("Failed batches", "failed_batches"),
    ("Dead-letter batches", "dead_letter_batches"),
    ("Skipped stores (already processed)", "skipped_stores"),
    ("Zero-product stores", "zero_product_stores"),
    ("Fetch failures", "fetch_failures"),
    ("Malformed responses", "malformed_responses"),
    ("Schema failures", "schema_failures"),
    ("Truncated responses", "truncated_responses"),
    ("Invalid records rejected", "invalid_records"),
    ("Missing keys at verification", "missing_keys"),
    ("Verification", "verification"),
)


def build_report(
    *,
    run_report: RunReport,
    findings: Sequence[Finding],
    anomalies: Sequence[Anomaly] = (),
    target: str = "Authorized assessment target",
    generated_at: str | None = None,
    llm: LLMClient | None = None,
) -> str:
    """Render the full Markdown assessment report."""
    if generated_at is None:
        generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    llm = llm if llm is not None else NullLLM()
    counts = _severity_counts(findings)
    stats = run_report.as_dict()

    lines: list[str] = []
    add = lines.append

    add(f"# Security Assessment Report — {ENGINE_NAME}")
    add("")
    add("| | |")
    add("|---|---|")
    add(f"| **Target** | {target} |")
    add(f"| **Generated** | {generated_at} |")
    add(f"| **Engine** | {ENGINE_NAME} {ENGINE_VERSION} |")
    add(f"| **Run verification** | {run_report.verification} |")
    add(f"| **Findings** | {len(findings)} "
        f"({counts['critical']} critical / {counts['high']} high / "
        f"{counts['medium']} medium / {counts['low']} low / "
        f"{counts['info']} info) |")
    add("")

    add("## Executive Summary")
    add("")
    add(_template_summary(run_report, findings))
    narrative_context = (
        f"Verification: {run_report.verification}. "
        f"Records committed: {run_report.committed_records}. "
        "Findings: "
        + "; ".join(
            f"{f.title} ({f.severity})" for f in findings[:10]
        )
    )
    narrative = None
    try:
        narrative = llm.narrative(narrative_context)
    except Exception:
        narrative = None
    if narrative:
        add("")
        add("### Analyst Narrative (LLM-assisted)")
        add("")
        add(narrative)
    add("")

    add("## Run Statistics")
    add("")
    add("| Metric | Value |")
    add("|---|---|")
    for label, key in _STAT_ROWS:
        add(f"| {label} | {stats.get(key, 0)} |")
    add("")

    add("## Findings Summary")
    add("")
    if findings:
        add("| ID | Finding | Severity | CVSS | Category | Evidence |")
        add("|---|---|---|---|---|---|")
        for f in findings:
            add(
                f"| {f.id} | {f.title} | {f.severity} | {f.cvss:.1f} "
                f"| {f.category} | {_evidence_cell(f)} |"
            )
    else:
        add("No findings.")
    add("")

    add("## Detailed Findings")
    add("")
    if not findings:
        add("No findings to detail.")
        add("")
    for f in findings:
        add(f"### {f.id} — {f.title}")
        add("")
        add(f"- **Severity:** {f.severity} (CVSS-style score {f.cvss:.1f})")
        add(f"- **Category:** {f.category}")
        if f.evidence:
            add("- **Evidence:** "
                + ", ".join(f"{k}={v}" for k, v in f.evidence.items()))
        add("")
        add(f.description)
        add("")
        add(f"**Remediation:** {f.recommendation}")
        add("")

    add("## Anomaly Detection")
    add("")
    if anomalies:
        add("Statistical detectors (robust z-score, IQR, isolation-style "
            "scoring) flagged the following observations:")
        add("")
        add("| Kind | Subject | Score | Detail |")
        add("|---|---|---|---|")
        for a in anomalies:
            add(f"| {a.kind} | {a.subject} | {a.score} "
                f"| {a.detail.replace('|', '/')} |")
    else:
        add("No statistical anomalies were flagged in the collected "
            "records or run metrics.")
    add("")

    add("## Methodology")
    add("")
    add("1. **Collection** — the Leviathan engine collected records from "
        "the in-scope API under the engagement's rules of engagement, "
        "with strict input validation and idempotent persistence.")
    add("2. **Statistical analysis** — deterministic detectors (z-score, "
        "median/MAD robust z-score, IQR fences, and an isolation-style "
        "scorer) screened prices, response sizes, and per-store failure "
        "rates for outliers.")
    add("3. **Insights engine** — run counters, detector output, and "
        "engagement observations were converted into severity-ranked "
        "findings with CVSS-style scores and evidence references.")
    add("4. **Reporting** — findings were rendered into this report; "
        "where an LLM endpoint is configured, an analyst narrative is "
        "generated from the finding titles only and marked as such.")
    add("")

    add("## Remediation Roadmap")
    add("")
    actionable = [f for f in findings if f.severity != "info"]
    if actionable:
        for i, f in enumerate(actionable, start=1):
            add(f"{i}. **[{f.severity}] {f.title}** — {f.recommendation}")
    else:
        add("No remediation actions required. Continue periodic "
            "reassessment.")
    add("")

    add("---")
    add("")
    add("*Generated by Leviathan AI for an authorized security "
        "assessment. Use only on systems you own or are explicitly "
        "authorized to test.*")
    add("")
    return "\n".join(lines)
