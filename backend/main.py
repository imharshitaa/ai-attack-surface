from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

from backend.api import (
    assets,
    attack_graph,
    copilot,
    dashboard,
    findings,
    redteam,
    remediation,
    remediation_jobs,
    reports,
    scans,
    threats,
    vulnerabilities,
)
from backend.database.session import SessionLocal, init_db

app = FastAPI(title="RECONX", description="AI Attack Surface & Security Testing Platform")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scans.router)
app.include_router(assets.router)
app.include_router(findings.router)
app.include_router(threats.router)
app.include_router(vulnerabilities.router)
app.include_router(redteam.router)
app.include_router(dashboard.router)
app.include_router(attack_graph.router)
app.include_router(copilot.router)
app.include_router(remediation.router)
app.include_router(remediation_jobs.router)
app.include_router(reports.router)


@app.on_event("startup")
def on_startup():
    init_db()
    from engines.threat_intelligence.seed import seed_threats

    db = SessionLocal()
    try:
        seed_threats(db)
    finally:
        db.close()


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "reconx-backend"}
