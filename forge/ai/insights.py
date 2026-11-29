"""Insights engine: run data in, severity-ranked findings out.

Consumes a :class:`~forge.models.RunReport`, the collected product
records, anomaly-detector output, and optional engagement *signals*
(facts observed during an authorized assessment, e.g. endpoints that
answered unsigned requests) and produces structured :class:`Finding`
objects ready for the report generator.

Every finding carries an evidence payload (counts and references back
into the run data) so a human reviewer can verify it without trusting
the engine blindly.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from ..models import Product, RunReport
from .anomaly import Anomaly

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

# Representative CVSS v3.1-style base score per severity band.
CVSS_BY_SEVERITY: dict[str, float] = {
    "critical": 9.3,
    "high": 7.5,
    "medium": 5.3,
    "low": 3.1,
    "info": 0.0,
}


@dataclass(frozen=True, slots=True)
class Finding:
    id: str            # assigned after ranking, e.g. "LEV-001"
    title: str
    severity: str      # critical | high | medium | low | info
    category: str      # api-security | data-integrity | api-behavior | reliability | observation
    description: str
    recommendation: str
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def cvss(self) -> float:
        return CVSS_BY_SEVERITY[self.severity]


def _mk(
    title: str,
    severity: str,
    category: str,
    description: str,
    recommendation: str,
    evidence: dict[str, Any] | None = None,
) -> Finding:
    return Finding(
        id="", title=title, severity=severity, category=category,
        description=description, recommendation=recommendation,
        evidence=evidence or {},
    )


def analyze_run(
    report: RunReport,
    products: Sequence[Product] = (),
    anomalies: Sequence[Anomaly] = (),
    signals: Mapping[str, Any] | None = None,
) -> list[Finding]:
    """Turn one run's data into severity-ranked findings.

    ``signals`` carries facts observed during the engagement that are
    not part of the run counters — all optional:

    - ``unsigned_endpoints`` (int): endpoints that returned data to
      requests with no valid signature
    - ``replay_accepted`` (bool): a replayed signed request was accepted
    - ``geo_blocks`` (int): HTTP 451 region-control responses observed
    - ``pinning_absent`` (bool): no certificate pinning observed in app
    - ``run_signer`` (str): signer used for this run (e.g. "NullSigner")
    """
    signals = signals or {}
    findings: list[Finding] = []

    # ── engagement signals: direct security observations ─────────────────
    unsigned = int(signals.get("unsigned_endpoints", 0) or 0)
    if unsigned > 0:
        findings.append(_mk(
            "Endpoints respond to unsigned requests",
            "high", "api-security",
            f"{unsigned} endpoint(s) returned data to requests carrying no "
            "valid request signature. Request signing that is not enforced "
            "server-side provides no protection against scraping or abuse.",
            "Enforce signature verification on the server for every "
            "protected endpoint; reject missing/invalid signatures with "
            "403 and alert on unsigned-request rates.",
            {"unsigned_endpoints": unsigned},
        ))

    if signals.get("replay_accepted"):
        findings.append(_mk(
            "Replayed requests are accepted",
            "high", "api-security",
            "A previously captured signed request was replayed and "
            "accepted, indicating missing or weak nonce/timestamp "
            "replay protection.",
            "Bind signatures to a single-use nonce and a short timestamp "
            "window (<= 5 minutes); store seen nonces server-side until "
            "expiry.",
            {"replay_accepted": True},
        ))

    if signals.get("pinning_absent"):
        findings.append(_mk(
            "Certificate pinning not observed in the mobile client",
            "medium", "api-security",
            "Runtime instrumentation observed no certificate pinning in "
            "the client, so traffic can be intercepted with a user-installed "
            "CA on a controlled device.",
            "Implement certificate pinning (with a backup pin and a "
            "rotation plan) for all API hosts used by the app.",
            {"pinning_absent": True},
        ))

    geo_blocks = int(signals.get("geo_blocks", 0) or 0)
    if geo_blocks > 0:
        findings.append(_mk(
            "Region controls enforced (HTTP 451 observed)",
            "info", "observation",
            f"{geo_blocks} response(s) returned HTTP 451 for out-of-region "
            "requests: the region/geo control is present and enforced. "
            "Note that header-based region signals remain spoofable and "
            "should not be the only control.",
            "Keep the 451 control, but treat region headers as a signal, "
            "not an authorization decision.",
            {"geo_blocks": geo_blocks},
        ))

    if signals.get("run_signer") == "NullSigner":
        findings.append(_mk(
            "Assessment requests were accepted without signing",
            "medium", "api-security",
            "This collection run used no request signer, yet the API "
            "returned data — corroborating that signature enforcement is "
            "absent or optional on the tested endpoints.",
            "Audit signature enforcement coverage across all endpoints, "
            "not only the ones behind the mobile client's main flows.",
            {"run_signer": "NullSigner"},
        ))

    # ── run reliability ──────────────────────────────────────────────────
    if report.fatal_error:
        findings.append(_mk(
            "Run terminated with a fatal error",
            "high", "reliability",
            f"The collection run hit a fatal error ({report.fatal_error}) "
            "and its results are incomplete.",
            "Investigate the fatal error before relying on this run's "
            "coverage; re-run the assessment for the affected scope.",
            {"fatal_error": report.fatal_error},
        ))

    if report.dead_letter_batches > 0:
        findings.append(_mk(
            "Batches dead-lettered during persistence",
            "high", "reliability",
            f"{report.dead_letter_batches} batch(es) could not be committed "
            "and were moved to dead-letter storage; their records are "
            "missing from the verified dataset.",
            "Review the dead-letter payloads and failure reasons, fix the "
            "root cause, and replay them through the idempotent writer.",
            {"dead_letter_batches": report.dead_letter_batches},
        ))
    elif report.failed_batches > 0:
        findings.append(_mk(
            "Batch commits failed during the run",
            "medium", "reliability",
            f"{report.failed_batches} batch commit(s) failed during the "
            "run (none reached dead-letter storage).",
            "Check writer/database health and confirm no records were "
            "lost; the run verification status reflects the impact.",
            {"failed_batches": report.failed_batches},
        ))

    if report.verification != "VERIFIED":
        findings.append(_mk(
            "Run completed with partial verification",
            "medium", "reliability",
            "Post-run verification could not confirm every expected record "
            f"(missing keys: {report.missing_keys}, unacknowledged: "
            f"{report.unacknowledged}). Treat coverage figures as a lower "
            "bound.",
            "Re-run verification after resolving persistence errors; do "
            "not present partial-coverage results as complete.",
            {"verification": report.verification,
             "missing_keys": report.missing_keys,
             "unacknowledged": report.unacknowledged},
        ))

    # ── API behavior / schema ────────────────────────────────────────────
    if report.truncated_responses > 0:
        findings.append(_mk(
            "Responses truncated at the page-size limit",
            "medium", "api-behavior",
            f"{report.truncated_responses} response(s) hit the maximum "
            "items-per-response limit. Truncation hides records beyond "
            "the page boundary from both collectors and monitoring, and "
            "often indicates silent pagination limits.",
            "Confirm the API's pagination contract; clients and monitors "
            "must page explicitly instead of assuming complete responses.",
            {"truncated_responses": report.truncated_responses},
        ))

    if report.schema_failures > 0:
        findings.append(_mk(
            "Schema drift detected in API responses",
            "medium", "api-behavior",
            f"{report.schema_failures} response(s) did not match the "
            "expected schema (missing items node or unparseable records). "
            "Undocumented schema changes break consumers and can mask "
            "data exposure changes.",
            "Version the API schema, publish changelogs for field-level "
            "changes, and add contract tests on the server side.",
            {"schema_failures": report.schema_failures},
        ))

    if report.malformed_responses > 0:
        findings.append(_mk(
            "Malformed responses observed",
            "low", "api-behavior",
            f"{report.malformed_responses} response(s) were not valid "
            "strict JSON (including non-finite constants).",
            "Ensure error paths return well-formed JSON with a stable "
            "error schema and correct content types.",
            {"malformed_responses": report.malformed_responses},
        ))

    if report.invalid_records > 0:
        top = sorted(
            report.invalid_reasons.items(), key=lambda kv: (-kv[1], kv[0])
        )[:5]
        findings.append(_mk(
            "Records rejected by strict validation",
            "low", "data-integrity",
            f"{report.invalid_records} record(s) failed strict validation "
            "and were excluded. Top reasons: "
            + ", ".join(f"{k}={v}" for k, v in top) + ".",
            "Fix the upstream data quality issues; validation rejections "
            "skew any analysis built on the collected dataset.",
            {"invalid_records": report.invalid_records,
             "top_reasons": dict(top)},
        ))

    if report.fetch_failures > 0:
        findings.append(_mk(
            "Fetch failures during collection",
            "low", "api-behavior",
            f"{report.fetch_failures} fetch attempt(s) failed (HTTP "
            "errors, geo-blocks, or transport errors). A high failure "
            "rate under load can indicate aggressive rate limiting — or "
            "an availability weakness.",
            "Review rate-limit thresholds and error responses (429/503) "
            "for correctness and for a documented Retry-After contract.",
            {"fetch_failures": report.fetch_failures},
        ))

    # ── anomaly-driven findings ──────────────────────────────────────────
    price_anoms = [a for a in anomalies if a.kind == "price_outlier"]
    if price_anoms:
        findings.append(_mk(
            "Price anomalies in collected records",
            "medium", "data-integrity",
            f"Statistical detection flagged {len(price_anoms)} product "
            "price(s) as outliers versus their peers. Extreme prices can "
            "indicate data-entry errors, currency/unit bugs, or tampered "
            "records.",
            "Review the flagged records with the data owner; add "
            "server-side range validation for price fields.",
            {"count": len(price_anoms),
             "subjects": [a.subject for a in price_anoms[:10]]},
        ))

    spikes = [a for a in anomalies if a.kind == "failure_spike"]
    if spikes:
        findings.append(_mk(
            "Per-store failure spikes",
            "low", "api-behavior",
            f"{len(spikes)} store(s) failed at a rate far above the "
            "run-wide average, suggesting store-specific throttling, "
            "regional controls, or backend instability.",
            "Investigate the flagged stores' backend and rate-limit "
            "configuration separately from global limits.",
            {"stores": [a.subject for a in spikes[:10]]},
        ))

    size_anoms = [a for a in anomalies if a.kind == "response_size"]
    if size_anoms:
        findings.append(_mk(
            "Response-size anomalies",
            "low", "data-integrity",
            f"{len(size_anoms)} response(s) had a byte size far from the "
            "run norm — a possible sign of inconsistent payloads, debug "
            "output, or over-fetching on specific endpoints.",
            "Diff the flagged responses against typical payloads; check "
            "for verbose error/debug fields leaking into production.",
            {"count": len(size_anoms),
             "subjects": [a.subject for a in size_anoms[:10]]},
        ))

    # ── positive / neutral observations ──────────────────────────────────
    if report.duplicate_batches > 0:
        findings.append(_mk(
            "Batch replay handled idempotently",
            "info", "observation",
            f"{report.duplicate_batches} duplicate batch(es) were "
            "recognized and skipped without double-writing records.",
            "No action required; idempotent ingestion behaved as "
            "designed.",
            {"duplicate_batches": report.duplicate_batches},
        ))

    if report.zero_product_stores > 0:
        findings.append(_mk(
            "Stores returned zero products",
            "info", "observation",
            f"{report.zero_product_stores} store(s) returned an empty "
            "catalog for the tested region/profile.",
            "Confirm with the business whether empty catalogs are "
            "expected for these stores/regions.",
            {"zero_product_stores": report.zero_product_stores},
        ))

    if not findings:
        findings.append(_mk(
            "No significant issues observed",
            "info", "observation",
            "The run completed and verified cleanly, and no detector or "
            "signal produced a finding for this scope.",
            "Continue periodic reassessment; controls degrade over time.",
            {},
        ))

    # ── rank: severity, then category, then title; assign stable IDs ────
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.category, f.title))
    return [
        Finding(
            id=f"LEV-{i:03d}", title=f.title, severity=f.severity,
            category=f.category, description=f.description,
            recommendation=f.recommendation, evidence=f.evidence,
        )
        for i, f in enumerate(findings, start=1)
    ]
