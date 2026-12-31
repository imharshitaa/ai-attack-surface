# RECONX — AI Attack Surface & Security Testing Platform

RECONX discovers AI/LLM infrastructure (local containers, HTTP inference endpoints, Kubernetes
workloads, and optionally simulated cloud AI inventory), classifies its exposure, maps it against a
curated AI/LLM threat library, runs safe red-team probes and a guided AI Security Testing Lab — with
real, controlled requests against your own authorized AI applications (LLM, RAG, AI Agent, Model API,
or Vector DB) — correlates attack paths, and tracks remediation — backed by a real database and a real
API, with a React/TypeScript operations-center UI.

It began as a small CLI scanner + Streamlit dashboard. That scanner's detection logic is still here
(`engines/discovery/legacy_scanner.py`), now hosted behind a FastAPI backend instead of a CSV file.

For the full module-by-module design, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Honesty & safety by design

- Simulated/illustrative data (mock cloud inventory, mock cloud telemetry, non-authorized red-team
  runs) is always labeled in the UI with a **Simulated** badge — never presented as a live result.
- Discovery alone never marks a finding `confirmed_vulnerability`. Findings start as
  `observed_exposure` or `suspected_weakness`; promotion to confirmed requires an explicit action.
- MITRE ATLAS tactics/techniques, OWASP Top 10 for LLM Applications IDs, and CVE/CWE/CVSS values are
  only ever used when they're real, documented identifiers — the platform does not invent them.
- Red Team Lab and the AI Security Testing Lab only ever run live, network-touching probes against a
  target that is **both** explicitly marked `authorized` **and** either matches the campaign's
  configured allowlist or resolves (via real DNS lookup) to a public, non-internal IP address — private,
  loopback, link-local, metadata (`169.254.169.254`), reserved, and multicast ranges are always
  rejected. Every other campaign runs fully simulated, with zero network calls. Live probes are bounded
  (short timeouts, a small fixed request ceiling that never relaxes regardless of intensity, benign
  canary payloads only) — there is no path to destructive or real exploit payloads, and campaigns can be
  cancelled mid-run. Credentials supplied for authenticated testing are used in-memory for the run only
  and are never persisted or logged; any secret pattern is redacted from stored evidence.
- Attack paths are always labeled **Hypothesis — not confirmed**; the graph never claims a confirmed
  exploit chain.
- AI Copilot answers are grounded only in retrieved platform records (assets/findings/threats) and
  will say so when it has nothing to cite, rather than inventing evidence or scores.
- LLM API keys are read from server-side environment variables only; the frontend never sees them.
- The Remediation Orchestrator never auto-merges a PR or pushes to a default branch, never executes
  AI-generated code or suggested tests (patch validation is static analysis only), and requires
  explicit operator authorization before any GitHub write. AI-generated patches are only ever labeled
  as such when a real LLM produced them — without `ANTHROPIC_API_KEY`, the fallback patch is marked
  `fallback_template` end-to-end, never presented as AI-generated.

## Modules

Command Center · AI Assets · Attack Surface · Threat Intelligence · Vulnerabilities ·
AI Security Testing Lab · Red Team Laboratory · Attack Graph · AI Copilot · Remediation ·
Remediation Center · Reports · Settings

## Stack

- **Backend**: Python, FastAPI, SQLAlchemy 2.0, Pydantic v2, SQLite by default (Postgres via
  `DATABASE_URL`).
- **Frontend**: Vite, React 19, TypeScript, Tailwind CSS v4, React Query, React Flow, Recharts.

## Running locally

### Backend

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cp .env.example .env   # optional — fill in DATABASE_URL / ANTHROPIC_API_KEY if desired
uvicorn backend.main:app --reload --port 8077
```

The API is now at `http://127.0.0.1:8077`, docs at `http://127.0.0.1:8077/docs`.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. The Vite dev server proxies `/api` to the backend on port 8077.

### Tests

```bash
pytest tests/
```

## Running with Docker Compose

```bash
docker compose up --build
```

This starts the backend on `:8077` and the frontend dev server on `:5173`, wired together over the
compose network. Set `DATABASE_URL` / `ANTHROPIC_API_KEY` in your shell or a `.env` file before
running to pass them through.

## Legacy CSV-only scanner

The original CLI workflow (no backend, no database, just `findings.csv`) still works:

```bash
python scripts/legacy_scan_cli.py --cloud-discovery --cloud-logs --include-kubernetes
```

## License

MIT
