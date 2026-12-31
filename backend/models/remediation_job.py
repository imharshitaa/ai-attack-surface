import datetime as dt

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.session import Base

# queued: ingested, not yet triaged. Each stage is an explicit, user-triggered
# transition (mirrors the Red Team Lab / basic Remediation pattern) — nothing
# auto-advances silently.
JOB_STATUSES = [
    "queued",
    "triaged",
    "analyzed",
    "patch_generated",
    "validated",
    "pr_open",
    "verified",
    "failed",
    "rejected",
]
VALIDATION_STATUSES = ["pending", "passed", "failed"]


class RemediationJob(Base):
    __tablename__ = "remediation_jobs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("security_findings.id"), nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="reconx")  # "reconx" | "sarif"
    external_fingerprint: Mapped[str] = mapped_column(String(128), default="", index=True)

    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(128), default="")
    severity: Mapped[str] = mapped_column(String(32), default="Medium")
    cwe_id: Mapped[str] = mapped_column(String(32), default="")
    cve_id: Mapped[str] = mapped_column(String(32), default="")

    risk_score: Mapped[float] = mapped_column(Float, default=0)
    risk_explanation: Mapped[str] = mapped_column(Text, default="[]")  # JSON list[str]

    repo_full_name: Mapped[str] = mapped_column(String(255), default="")
    base_branch: Mapped[str] = mapped_column(String(128), default="main")
    file_path: Mapped[str] = mapped_column(String(512), default="")
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)

    code_context: Mapped[str] = mapped_column(Text, default="")
    dependency_context: Mapped[str] = mapped_column(Text, default="[]")  # JSON list[str]
    analysis_note: Mapped[str] = mapped_column(Text, default="")

    ai_provider: Mapped[str] = mapped_column(String(32), default="")
    ai_confidence: Mapped[float] = mapped_column(Float, default=0)
    diff: Mapped[str] = mapped_column(Text, default="")
    explanation: Mapped[str] = mapped_column(Text, default="")
    suggested_tests: Mapped[str] = mapped_column(Text, default="")
    is_fallback: Mapped[bool] = mapped_column(Boolean, default=False)

    validation_status: Mapped[str] = mapped_column(String(16), default="pending")
    validation_results: Mapped[str] = mapped_column(Text, default="[]")  # JSON list[dict]

    authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    github_branch: Mapped[str] = mapped_column(String(255), default="")
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pr_url: Mapped[str] = mapped_column(String(512), default="")
    pr_state: Mapped[str] = mapped_column(String(32), default="")

    verification_status: Mapped[str] = mapped_column(String(32), default="unverified")
    verification_note: Mapped[str] = mapped_column(Text, default="")

    status: Mapped[str] = mapped_column(String(32), default="queued")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime, default=dt.datetime.utcnow, onupdate=dt.datetime.utcnow
    )

    finding = relationship("SecurityFinding")
    timeline = relationship(
        "RemediationTimelineEvent", back_populates="job", order_by="RemediationTimelineEvent.created_at"
    )


class RemediationTimelineEvent(Base):
    __tablename__ = "remediation_timeline_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(64), ForeignKey("remediation_jobs.id"))
    event_type: Mapped[str] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)

    job = relationship("RemediationJob", back_populates="timeline")
