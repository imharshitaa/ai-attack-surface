# AIvector — Architecture

AIvector is an AI Security Intelligence & Operations Platform: it discovers AI/LLM infrastructure,
classifies exposure, maps it against a curated threat library, runs safe red-team probes, and tracks
remediation — all backed by a real database, not a CSV file or hardcoded dashboard numbers.

It is a modular monolith. Nothing here is a microservice deployment; the module boundaries exist for
code organization, not network boundaries.

```
backend/              FastAPI app: DB models, Pydantic schemas, API routers, session management
  models/              SQLAlchemy ORM models (AIAsset, SecurityFinding, Threat, Vulnerability,
                        TestCampaign, TestRun, AttackPath, Remediation, ScanHistory, ...)
  schemas/              Pydantic request/response schemas
  api/                  one router module per resource (assets, findings, threats, scans, redteam,
                        attack_graph, copilot, remediation, reports, dashboard, vulnerabilities)
  services/             business logic called by routers (discovery_service, report_service, ids, ...)
  database/              engine/session setup (SQLite by default, Postgres via DATABASE_URL)
engines/
  discovery/            legacy_scanner.py (service fingerprinting, Docker/HTTP/K8s probes) +
                        cloud_discovery.py / cloud_logs.py (clearly-labeled simulated cloud inventory)
  exposure/              exposure classification + attack-path string helpers reused from discovery
  threat_intelligence/  curated static threat library (MITRE ATLAS + OWASP Top 10 for LLM Apps)
  vulnerability/         finding lifecycle status machine, confidence tiers
  ai_testing/            red-team test registry + safety-gated executors
  attack_graph/          correlation engine building graph nodes/edges and attack-path hypotheses
  risk/                  deterministic risk scoring + lightweight statistical anomaly heuristic
intelligence/
  classification/        z-score based anomaly heuristic (pure Python — not a trained ML model)
  copilot/                LLMProvider abstraction: AnthropicProvider + RuleBasedProvider fallback
  remediation/            remediation verification (live re-check where supported, manual otherwise)
frontend/               Vite + React + TypeScript + Tailwind SOC-style UI, React Query data layer
tests/                  pytest suite (risk scoring, dedup, red-team safety gate, threat search, copilot)
scripts/                dev helpers, incl. legacy_scan_cli.py (CSV-only mode for continuity)
reports/                default export output directory
docs/                   this file
```

## Data model

Core tables: `AIAsset`, `AssetRelationship`, `Threat`, `ThreatTechnique`, `Vulnerability`,
`SecurityFinding`, `TestCampaign`, `TestRun`, `Evidence`, `AttackPath`, `Remediation`, `ScanHistory`.

- Asset IDs are stable hashes of `(discovery_source, asset_name, endpoint)`, so re-running a scan
  updates `last_seen`/`scan_count` on the same row instead of creating duplicates.
- `is_simulated` marks data that is not a live probe result (currently: the mock cloud discovery and
  cloud telemetry modules, and red-team runs against non-allowlisted targets).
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

## Frontend

Vite + React 19 + TypeScript + Tailwind v4, hand-built shadcn-style primitives (no external component
library fetch), `lucide-react` icons, `recharts` for charts, `reactflow` for the Attack Graph,
`react-router-dom` for the 11 nav routes, and `@tanstack/react-query` for all data fetching against the
FastAPI backend (proxied through `/api` in dev via Vite's `server.proxy`). Every illustrative or
simulated value is visually labeled (`SimulatedBadge`, `HypothesisBadge`, `ConfidenceBadge`) rather than
presented as confirmed. Every page has real loading/empty/error states — there are no placeholder
pages or dead buttons.

## Running it

See the root `README.md` for exact run commands (local dev and docker-compose).
