import datetime as dt

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.session import Base


class TestCampaign(Base):
    __tablename__ = "test_campaigns"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    target_url: Mapped[str] = mapped_column(String(512), default="")
    scope_config: Mapped[str] = mapped_column(Text, default="{}")
    authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="draft")
    app_type: Mapped[str] = mapped_column(String(32), default="llm")
    asset_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("ai_assets.id"), nullable=True)
    intensity: Mapped[str] = mapped_column(String(16), default="standard")
    auth_type: Mapped[str] = mapped_column(String(32), default="none")
    auth_header_name: Mapped[str] = mapped_column(String(128), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)

    runs = relationship("TestRun", back_populates="campaign")


class TestRun(Base):
    __tablename__ = "test_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    campaign_id: Mapped[str] = mapped_column(String(64), ForeignKey("test_campaigns.id"))
    test_key: Mapped[str] = mapped_column(String(128))
    category: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32), default="pending")
    severity: Mapped[str] = mapped_column(String(32), default="Informational")
    risk_score: Mapped[float] = mapped_column(Float, default=0)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True)
    result_summary: Mapped[str] = mapped_column(Text, default="")
    remediation_text: Mapped[str] = mapped_column(Text, default="")
    outcome: Mapped[str] = mapped_column(String(32), default="pending")
    confidence: Mapped[str] = mapped_column(String(32), default="")
    finding_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("security_findings.id"), nullable=True
    )
    started_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

    campaign = relationship("TestCampaign", back_populates="runs")


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    test_run_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("test_runs.id"), nullable=True)
    finding_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("security_findings.id"), nullable=True
    )
    evidence_type: Mapped[str] = mapped_column(String(64), default="text")
    content: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)
