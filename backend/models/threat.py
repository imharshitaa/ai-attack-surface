import datetime as dt

from sqlalchemy import DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.session import Base


class Threat(Base):
    __tablename__ = "threats"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    category: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(32), default="Medium")
    mitre_atlas_tactic: Mapped[str] = mapped_column(String(128), default="")
    mitre_atlas_technique: Mapped[str] = mapped_column(String(255), default="")
    owasp_genai_id: Mapped[str] = mapped_column(String(32), default="")
    affected_components: Mapped[str] = mapped_column(Text, default="[]")
    mitigations: Mapped[str] = mapped_column(Text, default="[]")
    test_case_refs: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=dt.datetime.utcnow)

    techniques = relationship("ThreatTechnique", back_populates="threat")


class ThreatTechnique(Base):
    __tablename__ = "threat_techniques"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    threat_id: Mapped[str] = mapped_column(String(64), ForeignKey("threats.id"))
    technique_name: Mapped[str] = mapped_column(String(255))
    mitre_atlas_id: Mapped[str] = mapped_column(String(64), default="")
    description: Mapped[str] = mapped_column(Text, default="")

    threat = relationship("Threat", back_populates="techniques")
