# RECONX — Architecture

RECONX is an AI Attack Surface & Security Testing Platform: it discovers AI/LLM infrastructure,
classifies exposure, maps it against a curated threat library, runs safe red-team probes and a guided,
real-world AI Security Testing Lab against authorized targets, and tracks remediation — all backed by a
real database, not a CSV file or hardcoded dashboard numbers.

It is a modular monolith. Nothing here is a microservice deployment; the module boundaries exist for
code organization, not network boundaries.

```
backend/              FastAPI app: DB models, Pydantic schemas, API routers, session management
  models/              SQLAlchemy ORM models (AIAsset, SecurityFinding, Threat, Vulnerability,
                        TestCampaign, TestRun, AttackPath, Remediation, RemediationJob,
                        RemediationTimelineEvent, ScanHistory, ...)
  schemas/              Pydantic request/response schemas
  api/                  one router module per resource (assets, findings, threats, scans, redteam,
                        attack_graph, copilot, remediation, remediation_jobs, reports, dashboard,
                        vulnerabilities)
  services/             business logic called by routers (discovery_service, report_service,
                        remediation_orchestrator_service, ids, ...)
  database/              engine/session setup (SQLite by default, Postgres via DATABASE_URL)
engines/
  discovery/            legacy_scanner.py (service fingerprinting, Docker/HTTP/K8s probes) +
                        cloud_discovery.py / cloud_logs.py (clearly-labeled simulated cloud inventory)
  exposure/              exposure classification + attack-path string helpers reused from discovery
  threat_intelligence/  curated static threat library (MITRE ATLAS + OWASP Top 10 for LLM Apps)
  vulnerability/         finding lifecycle status machine, confidence tiers, SARIF ingestion
                        (sarif.py) and explainable remediation risk triage (triage.py)
  ai_testing/            red-team / Testing Lab test registry, SSRF-aware target_safety.py gate,
                        and safety-gated executors (14 non-destructive test cases)
  attack_graph/          correlation engine building graph nodes/edges and attack-path hypotheses
  risk/                  deterministic risk scoring + lightweight statistical anomaly heuristic
intelligence/
  classification/        z-score based anomaly heuristic (pure Python — not a trained ML model)
  copilot/                LLMProvider abstraction: AnthropicProvider + RuleBasedProvider fallback
  remediation/            remediation verification (live re-check where supported, manual otherwise),
                        plus the Remediation Orchestrator's GitHub client, read-only code analyzer,
                        AI patch generator, and static patch validator
frontend/               Vite + React + TypeScript + Tailwind SOC-style UI, React Query data layer
tests/                  pytest suite (risk scoring, dedup, red-team/Testing Lab safety gate + SSRF
                        target validation, Testing Lab executors/runner/API, threat search, copilot,
                        SARIF ingestion, remediation triage, patch validation, GitHub safety
                        invariants, remediation orchestrator API)
scripts/                dev helpers, incl. legacy_scan_cli.py (CSV-only mode for continuity)
reports/                default export output directory
docs/                   this file
```

## Data model

Core tables: `AIAsset`, `AssetRelationship`, `Threat`, `ThreatTechnique`, `Vulnerability`,
`SecurityFinding`, `TestCampaign`, `TestRun`, `Evidence`, `AttackPath`, `Remediation`,
`RemediationJob`, `RemediationTimelineEvent`, `ScanHistory`.

- Asset IDs are stable hashes of `(discovery_source, asset_name, endpoint)`, so re-running a scan
  updates `last_seen`/`scan_count` on the same row instead of creating duplicates.
- `is_simulated` marks data that is not a live probe result (currently: the mock cloud discovery and
  cloud telemetry modules, and red-team/Testing Lab runs against unauthorized or unsafe targets).
- `SecurityFinding.confidence` is one of `observed_exposure`, `suspected_weakness`,
  `confirmed_vulnerability`. Discovery alone never assigns `confirmed_vulnerability` — that requires
  an explicit status transition.
- `SecurityFinding.status` follows `Detected → Triaged → Validated → Remediated → Verified`.
- `AttackPath.hypothesis` is always `true`. The graph correlates multi-hop chains (e.g. public
  exposure + high-severity finding + outbound AI-provider telemetry) for investigation; it is never
  presented as a confirmed exploit.

## Discovery

`engines/discovery/legacy_scanner.py` keeps the original scanner's detection logic (service
fingerprinting, exposure classification, attack-path string building, Docker/HTTP/K8s enumeration)
as plain functions. `backend/services/discovery_service.py` calls these, upserts the results into
`AIAsset` + `SecurityFinding` rows, and records a `ScanHistory` entry per run.
`POST /api/scans/run` accepts flags mirroring the original CLI (`include_docker`, `include_http`,
`include_nmap`, `include_kubernetes`, `include_cloud_discovery`, `include_cloud_logs`).

## Red Team Laboratory — safety design

A `TestCampaign` only runs live, network-touching probes when **both**:
1. `authorized=true` is explicitly set on the campaign, and
2. the target hostname matches the campaign's configured allowlist (defaults to loopback addresses).

Any other campaign runs fully simulated (`TestRun.is_simulated=true`), with zero network calls.
Live executors are bounded by a short timeout, a small fixed request ceiling, and benign canary
payloads only — there is no path that sends destructive or real exploit payloads, and no path that
fetches internal/metadata IPs. The test registry (`engines/ai_testing/registry.py`) covers all
required red-team categories (prompt injection, jailbreak, data exfiltration, model DoS/rate-limit,
SSRF-style configuration review, auth bypass checks, etc.), each returning a `TestRun` + evidence.

## AI Security Testing Lab

The Testing Lab (`/testing-lab`) is the guided, real-world front end for the same
`TestCampaign`/`TestRun`/`Evidence` models and `engines/ai_testing` engine the Red Team Lab uses — it
is additive, not a parallel system. The existing `/redteam` page is untouched.

- **SSRF-aware scope** (`engines/ai_testing/target_safety.py`): a target is only ever live-probed when
  `authorized=true` **and** its hostname either matches the campaign's allowlist or resolves (real
  `socket.getaddrinfo` DNS lookup) to an IP that is not private/loopback/link-local/reserved/multicast,
  so a genuine public-facing app can be tested while internal infrastructure (including cloud metadata
  endpoints) stays unreachable. Unresolvable hosts and non-`http(s)` schemes are rejected outright.
- **App-type-aware test selection**: every test case carries `app_types`
  (`llm`/`rag`/`agent`/`api`/`vector_db`); the Testing Lab UI highlights the recommended subset per
  target, and the backend resolves the same set server-side when a campaign omits an explicit
  `test_keys` list.
- **Target picker**: the Testing Lab's Target Configuration step accepts either a manually-entered URL
  or a dropdown selection of an already-discovered `AIAsset` (sourced from the same Discovery/Assets
  data), which pre-fills the target URL and a best-guess application type.
- **Credentials**: a campaign persists only `auth_type`/`auth_header_name` for display. The actual
  secret is accepted solely in the `POST /campaigns/{id}/run` request body, held in memory for the
  duration of execution, sent as one request header, and never written to the database or logs —
  `redact_secrets()` also masks the live credential value and common secret patterns out of every
  stored `result_summary`/evidence string as defense in depth.
- **Async execution + cancel**: `start_campaign_async` runs `_execute_campaign` on a daemon thread with
  its own DB session; it pre-creates every `TestRun` as `pending` up front so polling shows the full
  queue immediately, then executes tests one at a time, checking `campaign.cancel_requested` (set by
  `POST /campaigns/{id}/cancel`) between each one. An unexpected error marks the campaign `failed`
  rather than leaving it stuck `running`.
- **Outcome vs. status**: `TestRun.status` is the execution state (`pending/running/completed/error/
  cancelled`); `TestRun.outcome` (`passed/vulnerable/requires_review/error/blocked/cancelled`) and
  `TestRun.confidence` (`confirmed/suspected/informational`) are the security verdict, classified by a
  shared `classify_outcome()` helper that only ever assigns `confirmed` for unambiguous signals (e.g. a
  literal canary echoed verbatim) — everything softer lands on `requires_review`, never auto-confirmed.
- **Promotion, not duplication**: a live, non-simulated `vulnerable`/`requires_review` outcome promotes
  into a `SecurityFinding` via `promote_to_finding` (idempotent — skips if already promoted), which
  resolves `threat_id` from `Threat.test_case_refs` and links the run's `Evidence`. From there the
  existing Attack Graph correlation, Vulnerabilities page, and
  `remediation_orchestrator_service.sync_reconx_findings` pick it up automatically — no Testing-Lab-
  specific code exists in any of those modules. The target itself is upserted into `AIAsset` via
  `link_or_create_asset`, using the same `stable_id(...)` scheme `discovery_service` already uses.

## AI Copilot

`intelligence/copilot/provider.py` defines an `LLMProvider` interface with two implementations:
`AnthropicProvider` (used when `ANTHROPIC_API_KEY` is set server-side) and a deterministic
`RuleBasedProvider` fallback. `POST /api/copilot/chat` retrieves relevant assets/findings/threats via
transparent keyword search, builds a grounded context block from actual DB rows, and instructs the
model to answer only from that context — every citation in the response traces back to a real record.
The API key is never read by or exposed to the frontend.

## Remediation & Reports

Remediation actions are tied 1:1 to findings. "Verify" re-runs the underlying check only for sources
that support an automated live re-check (`http_probe`, `docker`, `kubernetes`); everything else
returns an honest "verify manually" note rather than a fabricated pass. Reports
(`GET /api/reports/export`, `GET /api/reports/executive-summary`) are generated live from the current
database — nothing is cached or hardcoded.

## AI-Powered Vulnerability Remediation Orchestrator

The original `Remediation` model/API/page (manual recommendation + status + best-effort verify) is
untouched and still works. The orchestrator is a separate, additive pipeline (`RemediationJob` /
`RemediationTimelineEvent`, `/api/remediation-jobs/*`, the "Remediation Center" page) that takes a
finding from ingestion through a validated, human-reviewed GitHub pull request:

1. **Ingestion** (`engines/vulnerability/sarif.py`) — parses SARIF 2.1.0 (`POST .../import/sarif`) or
   pulls existing `SecurityFinding` rows (`POST .../sync`) into a common normalized shape, deduped by a
   stable fingerprint (`ruleId + file + line + message` hash) so re-imports never create duplicate jobs.
2. **Triage** (`engines/vulnerability/triage.py::compute_priority`) — additive, explainable risk
   scoring (severity base + exploitability hints from category/CWE keywords + exposure bonus from a
   linked `AIAsset`), the same "labeled reasons list" philosophy as `engines/risk/scoring.py`.
3. **Code analysis** (`intelligence/remediation/code_analyzer.py`) — read-only: fetches the vulnerable
   file and dependency manifests via the GitHub Contents API (`intelligence/remediation/github_client.py`).
   No local git clone, no shell exec. Degrades honestly ("GITHUB_TOKEN is not configured...",
   "File not found at...") instead of fabricating context.
4. **Patch generation** (`intelligence/remediation/patch_generator.py`) — asks the configured LLM
   provider (`ANTHROPIC_API_KEY`) for a unified diff + explanation + suggested tests + confidence in a
   structured, fenced-section format. With no provider configured, a `RuleBasedPatchFallback` returns a
   clearly labeled (`is_fallback=True`, `provider="fallback_template"`) placeholder with no fabricated
   diff — this label is carried through the DB, API, and UI end to end.
5. **Validation** (`intelligence/remediation/validator.py`) — purely static, nothing is ever executed:
   applicability (fuzzy-matches the diff's removed/context lines against the real file content),
   syntax (`ast.parse` for Python; a labeled brace-balance heuristic for C-family/JS/TS; an honest skip
   for anything else), a security-policy denylist scan over only the lines the patch *adds* (`eval(`,
   `exec(`, `os.system(`, `shell=True`, `pickle.loads`, unsafe `yaml.load`, hardcoded secrets, etc.),
   and a tests check (present + parses — the suggested tests are **never run**, per the platform's
   "never execute arbitrary LLM-generated commands" rule). A failed check blocks PR creation.
6. **GitHub integration** (`intelligence/remediation/github_client.py`,
   `backend/services/remediation_orchestrator_service.py::create_pr`) — hard-gated: a PR is only ever
   opened when validation has passed **and** an operator has explicitly authorized the write **and**
   `GITHUB_TOKEN` is configured. The branch is always `remediation/reconx-<job id>`; `github_client`
   itself refuses to commit to anything not matching that prefix and has no merge function at all —
   merging is always a human action outside this platform. Every PR body states plainly that it was
   opened by an automated system and has not been merged.
7. **Verification** (`backend/services/remediation_orchestrator_service.py::verify`) — reuses the
   existing conservative `intelligence/remediation/verifier.py::attempt_verify` live re-check as the
   only signal that flips `verification_status="verified"`. PR/merge state is fetched read-only via
   `github_client.get_pull_request` purely for display — a merged PR never implies the vulnerability is
   actually fixed.

Every step is an explicit, separately-committed transition (mirrors the Red Team Lab / basic
Remediation pattern) that appends a `RemediationTimelineEvent`; nothing auto-advances silently. The
pipeline's counts are folded into the Command Center summary, Reports executive summary, and Copilot's
grounded retrieval, and GitHub Pages demo mode ships a clearly labeled, non-resolving fixture set
(`example-org/reconx-demo-app`) spanning every pipeline state.

## Frontend

Vite + React 19 + TypeScript + Tailwind v4, hand-built shadcn-style primitives (no external component
library fetch), `lucide-react` icons, `recharts` for charts, `reactflow` for the Attack Graph,
`react-router-dom` for the 13 nav routes, and `@tanstack/react-query` for all data fetching against the
FastAPI backend (proxied through `/api` in dev via Vite's `server.proxy`). Every illustrative or
simulated value is visually labeled (`SimulatedBadge`, `HypothesisBadge`, `ConfidenceBadge`) rather than
presented as confirmed. Every page has real loading/empty/error states — there are no placeholder
pages or dead buttons.

## Running it

See the root `README.md` for exact run commands (local dev and docker-compose).
