# Leviathan — Mobile API Security Research Framework

A Python framework that demonstrates, end to end, how a modern mobile app's
API defenses are analyzed during an **authorized security assessment** — and
how resilient, test-driven tooling is built around that analysis.

Leviathan was built to answer the questions a security team asks about its
own mobile backend:

- How strong is our request signing, really? Can it be reproduced outside the app?
- What does our TLS fingerprint look like to a network-level observer?
- Do geo/region controls hold up against header manipulation?
- How does the API behave under sustained, concurrent, rate-limited load?

> **Responsible use:** This project is a capabilities demonstration for
> authorized security research and defensive assessment only. See
> [Responsible Use](#responsible-use) below.

---

## What It Demonstrates

### 1. Request-signing analysis (`forge/signer.py`)
Many mobile APIs sign every request with HMAC-SHA256 bound to the method,
host, path, timestamp, nonce, and a body hash — and reject unsigned or
replayed requests with 403. Leviathan shows how that scheme can be fully
characterized: the signing key is observed at runtime (below), the exact
string-to-sign format is reconstructed, and fresh, valid signatures are then
computed independently in Python for every request.

### 2. Frida runtime instrumentation (`forge/frida_hooks.js`, `forge/frida_bridge.py`)
A Frida script for Android (OkHttp 3.x / 4.x) that hooks:

- `javax.crypto.Mac.init()` / `doFinal()` — observes HMAC key material and
  input→output pairs to verify the signing format
- `okhttp3.Request$Builder` — captures the live header set the app sends
- `okhttp3.CertificatePinner` and the OkHttp SSL stack — documents how
  certificate pinning and TLS validation behave under instrumentation
- `WebViewClient` — covers hybrid/WebView traffic

A Python bridge manages attach/spawn, session lifecycle, and periodic
header refresh, exposing everything to the rest of the framework over RPC.

### 3. TLS fingerprinting (`forge/transport_cffi.py`)
An async transport built on `curl_cffi` that presents a browser-grade
TLS/JA3 fingerprint, rotates browser profiles, attaches fresh signatures and
region headers per request, and classifies responses (200 / 401 / 403 /
429 / 451) so defensive controls can be measured individually.

### 4. Resilient async collection engine (`forge/harvester.py`, `forge/adaptive.py`)
A worker-pool harvester with bounded concurrency, retry with backoff,
per-target result accounting, and an **adaptive semaphore** that halves
throughput on rate-limit signals and recovers gradually — the same control
loop a well-behaved API client (or a load-testing tool) should implement.

### 5. Idempotent persistence with resume (`forge/writer.py`, `forge/models.py`)
All results land in SQLite through a single-writer thread with:

- Canonical, content-derived batch IDs — replaying a batch is a no-op
  (`duplicate`, never double-written)
- A processed-target registry, so an interrupted run **resumes** instead of
  starting over
- Dead-letter storage for failed batches, strict input validation
  (typed price parsing, identifier rules, strict JSON), and post-run
  verification of every expected record

### 6. AI analysis layer — Leviathan AI (`forge/ai/`)
The **AI Edition** adds a pure-stdlib intelligence layer on top of the
collection engine — no heavy ML dependencies, fully deterministic
(seeded), and offline by default:

- **Statistical anomaly detection** (`forge/ai/anomaly.py`) — z-score,
  median/MAD robust z-score, and IQR-fence detectors plus a compact
  isolation-forest-style scorer flag price outliers, response-size
  anomalies, and per-store failure spikes in the collected data.
- **Insights engine** (`forge/ai/insights.py`) — converts run metrics,
  detector output, and engagement observations (e.g. endpoints that
  answered unsigned requests, replay acceptance, geo-block patterns,
  schema drift) into severity-ranked findings with CVSS-style scores
  and evidence references.
- **Assessment report generator** (`forge/ai/report.py`) — renders a
  client-ready Markdown report: executive summary, findings table,
  detailed findings with remediation guidance, methodology, and a
  prioritized remediation roadmap. An optional LLM narrative hook
  (any OpenAI-compatible endpoint) activates only when
  `LEVIATHAN_LLM_API_KEY` is set — never required, never hardcoded.
- **Bandit-style adaptive tuning** (`forge/ai/adaptive_ai.py`) — a
  UCB1 / epsilon-greedy multi-armed bandit learns per-store concurrency
  and retry budgets from observed success/failure feedback, going
  beyond fixed rate-limit heuristics.

Generate a report after any run:

```bash
leviathan --base-url https://api.example.com/v1 \
          --stores 101,102,103 \
          --ai-report ./assessment-report.md
```

## Architecture

```
            ┌──────────────────── Android device ────────────────────┐
            │  Example app (OkHttp)                                   │
            │    ▲ Frida hooks: Mac.init · headers · pinning          │
            └────┼────────────────────────────────────────────────────┘
                 │ RPC (headers, signing key)
          forge/frida_bridge.py
                 │
   ┌─────────────▼──────────────┐        ┌──────────────────────────┐
   │ forge/signer.py            │        │ forge/location.py        │
   │ HMAC-SHA256 request signing│        │ region/locale header sets │
   └─────────────┬──────────────┘        └────────────┬─────────────┘
                 │  fresh signature + headers per request
          ┌──────▼───────────────────────────────────▼──────┐
          │ forge/transport_cffi.py (curl_cffi, JA3)      │
          │        or HttpxTransport                      │
          └──────┬────────────────────────────────────────┘
                 │ FetchResult stream
          ┌──────▼──────────────┐   ┌───────────────────────────────┐
          │ forge/harvester.py  │──▶│ forge/adaptive.py             │
          │ worker pool, retry, │   │ rate-limit-aware concurrency  │
          │ run reporting       │   └───────────────────────────────┘
          └──────┬──────────────┘
                 │ validated batches (forge/models.py)
          ┌──────▼──────────────┐
          │ forge/writer.py     │  SQLite: products · batches ·
          │ single-writer,      │  processed registry · dead letters
          │ idempotent, resume  │
          └─────────────────────┘
   Entry point: forge/cli.py  (secret-redacting logs, structured run report)
```

## Tech Stack

| Layer        | Technology                                   |
|--------------|----------------------------------------------|
| Language     | Python 3.11+ (asyncio, dataclasses, typing)  |
| Mobile hooks | Frida 16+, JavaScript (Android / OkHttp)     |
| HTTP/TLS     | curl_cffi (browser TLS impersonation), httpx |
| Storage      | SQLite (WAL, single-writer queue)            |
| AI layer     | Pure-stdlib statistics + bandit policies; optional OpenAI-compatible LLM hook |
| Testing      | pytest, pytest-asyncio — 47 tests            |

## Quick Start

```bash
git clone <this-repo> && cd leviathan-framework
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Run against an API **you own or are authorized to test**:

```bash
leviathan --base-url https://api.example.com/v1 \
          --stores 101,102,103 \
          --area area_a \
          --frida-package com.example.app \
          --use-cffi
```

All hosts, package names, and region values in this repository are
**examples** (`api.example.com`, `com.example.app`, `AREA_A`–`AREA_D`) —
configure them for your own authorized test target.

## Running the Tests

```bash
python -m pytest        # 47 tests: signing, validation, persistence,
                        # idempotent replay, resume/skip, location headers,
                        # plus the full Leviathan AI suite (tests/test_ai.py)
```

The suite covers the signing format byte-for-byte, strict price/identifier
validation, idempotent batch replay, processed-target resume, and the
adaptive behaviors of the collection engine — plus deterministic tests
for every AI module (detectors, insights engine, report generator, LLM
hook, bandit tuner, CLI wiring) — no network or device required.

## Project Layout

```
leviathan-framework/
├── forge/
│   ├── cli.py             # entry point, redacting log filter, run report
│   ├── signer.py          # HMAC-SHA256 dynamic request signing
│   ├── frida_bridge.py    # Frida session lifecycle + RPC bridge
│   ├── frida_hooks.js     # Android instrumentation (OkHttp / crypto)
│   ├── transport_cffi.py  # TLS-impersonating async transport
│   ├── harvester.py       # async collection engine + reporting
│   ├── adaptive.py        # rate-limit-aware adaptive semaphore
│   ├── location.py        # region/locale header sets (example values)
│   ├── models.py          # strict validation, canonical batch IDs
│   ├── writer.py          # SQLite persistence, resume, dead letters
│   └── ai/                # Leviathan AI edition (pure stdlib)
│       ├── anomaly.py     # z-score / robust MAD / IQR / isolation scoring
│       ├── insights.py    # severity-ranked findings engine
│       ├── report.py      # Markdown assessment reports + optional LLM hook
│       └── adaptive_ai.py # bandit-style concurrency & retry tuning
├── tests/
│   ├── test_forge.py      # core-framework pytest suite
│   └── test_ai.py         # Leviathan AI pytest suite (47 tests total)
└── pyproject.toml
```

## Responsible Use

This framework exists to help security professionals and engineering teams
**evaluate and strengthen their own mobile applications and APIs**.

- Use it only on systems you own, or where you hold explicit, written
  authorization to perform security testing.
- Instrumentation, signing analysis, and pinning/TLS evaluation are
  assessment techniques for authorized engagements — not a license to
  access third-party systems, data, or services.
- No real target, endpoint, credential, or key is included in this
  repository; every identifier is a generic example.
- If you discover a vulnerability in a third-party product, disclose it
  responsibly to the vendor.

## Author

Built by **Seif Sayed** — Mobile Application Security & API Security
specialist. Available for authorized mobile/API security assessments:
API security reviews, mobile app security assessments, and remediation
support. *(Contact details in the services one-pager accompanying this
portfolio.)*

**Licensing / engagements:** the Leviathan AI edition powers the
top-tier engagement — **Enterprise AI-Assisted Assessment, from
$5,000** — including the AI-generated findings report, anomaly
monitoring setup, remediation support, and a full retest.
