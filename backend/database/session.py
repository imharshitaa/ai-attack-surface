"""SQLAlchemy engine/session setup. SQLite by default, swap via DATABASE_URL for Postgres."""

import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_SQLITE_URL = f"sqlite:///{REPO_ROOT / 'reconx.db'}"
DATABASE_URL = os.environ.get("DATABASE_URL", DEFAULT_SQLITE_URL)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    # Import models so they register with Base.metadata before create_all.
    from backend.models import (  # noqa: F401
        asset,
        attack_path,
        finding,
        redteam,
        remediation,
        remediation_job,
        scan,
        threat,
        vulnerability,
    )

    Base.metadata.create_all(bind=engine)
