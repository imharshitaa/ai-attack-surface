import datetime as dt

from sqlalchemy import DateTime, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.session import Base

# Lifecycle: Detected -> Triaged -> Validated -> Remediated -> Verified
FINDING_STATUSES = ["Detected", "Triaged", "Validated", "Remediated", "Verified"]
# observed_exposure: seen but not proven risky; suspected_weakness: likely issue; confirmed_vulnerability: validated
CONFIDENCE_LEVELS = ["observed_exposure", "suspected_weakness", "confirmed_vulnerability"]


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("ai_assets.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(128))
    severity: Mapped[str] = mapped_column(String(32))
    risk_score: Mapped[float] = mapped_column(Float, default=0)
    confidence: Mapped[str] = mapped_column(String(32), default="observed_exposure")
    evidence: Mapped[str] = mapped_column(Text, default="")
    detection_source: Mapped[str] = mapped_column(String(64), default="")
    threat_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("threats.id"), nullable=True)
    vulnerability_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("vulnerabilities.id"), nullable=True
    )
    framework_mapping: Mapped[str] = mapped_column(Text, default="{}")
    remediation_text: Mapped[str] = mapped_column(Text, default="")
    attack_path: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(32), default="Detected")
    scan_id: Mapped[str | None] = mapped_column(String(64), ForeignKey("scan_history.id"), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime, default=dt.datetime.utcnow, onupdate=dt.datetime.utcnow
    )

    asset = relationship("AIAsset", back_populates="findings")
