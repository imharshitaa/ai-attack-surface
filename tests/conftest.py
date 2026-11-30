import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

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
        scan,
        threat,
        vulnerability,
    )

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(autocommit=False, autoflush=False, bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()
