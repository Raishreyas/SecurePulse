"""Shared pytest configuration and test fixtures for SecurePulse."""
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.core.auth_deps import get_current_admin
from app.db.database import Base, get_db, configure_sqlite_connection, SessionLocal
from app.models.user import User
from app.services.scan_queue import scan_queue
from app.core.rate_limiter import login_rate_limiter

# Import all models explicitly so SQLAlchemy metadata is fully populated before create_all.
# Using aliased imports avoids shadowing the FastAPI `app` name bound above.
from app.models import repository as _repo_model  # noqa: F401
from app.models import scan as _scan_model  # noqa: F401
from app.models import finding as _finding_model  # noqa: F401
from app.models import scan_scanner_run as _run_model  # noqa: F401
from app.models import user as _user_model  # noqa: F401

# Shared isolated in-memory SQLite database for test suites
TEST_DATABASE_URL = "sqlite:///:memory:"

test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)


@event.listens_for(test_engine, "connect")
def _test_engine_sqlite_connect(dbapi_connection, connection_record):
    configure_sqlite_connection(dbapi_connection, connection_record)


TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


def override_get_db():
    """Dependency override providing isolated in-memory test DB session."""
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


def override_get_current_admin():
    """Default test override returning a mock active admin user."""
    return User(
        id=1,
        username="testadmin",
        hashed_password="mock_hashed_password",
        is_active=True,
    )


@pytest.fixture(autouse=True)
def setup_test_database():
    """Ensure clean table schema, clean rate limiter, and clean worker queue for every test run."""
    login_rate_limiter.reset()
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_admin] = override_get_current_admin
    scan_queue.set_session_factory(TestingSessionLocal)
    scan_queue.reset(wait=True)
    Base.metadata.create_all(bind=test_engine)
    yield
    # Safely drain / wait for any background worker to finish before dropping tables
    scan_queue.reset(wait=True)
    scan_queue.set_session_factory(SessionLocal)
    Base.metadata.drop_all(bind=test_engine)
    app.dependency_overrides.pop(get_current_admin, None)
    login_rate_limiter.reset()

