import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.database.session import Base


@pytest.fixture()
def db_session():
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

    # StaticPool keeps a single shared connection alive across threads — required
    # for FastAPI TestClient-based tests, where endpoint handlers run in a worker
    # thread and would otherwise see a brand-new (empty) in-memory SQLite database.
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(autocommit=False, autoflush=False, bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()
