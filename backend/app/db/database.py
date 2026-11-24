"""SQLAlchemy engine and session factory for SQLite."""
import logging
from typing import Optional
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import settings

logger = logging.getLogger(__name__)

# SQLite requires this flag for multi-threaded use (FastAPI runs threads)
connect_args = (
    {"check_same_thread": False}
    if settings.database_url.startswith("sqlite")
    else {}
)

engine = create_engine(settings.database_url, connect_args=connect_args)


def configure_sqlite_connection(dbapi_connection, connection_record=None) -> None:
    """
    Enforce foreign key constraints and set a busy timeout for SQLite connections.
    Called on every newly created SQLite DBAPI connection.
    """
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys = ON;")
    cursor.execute("PRAGMA busy_timeout = 5000;")
    cursor.close()


if settings.database_url.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _sqlite_connect_listener(dbapi_connection, connection_record):
        configure_sqlite_connection(dbapi_connection, connection_record)


def init_sqlite_wal(target_engine: Engine, database_url: Optional[str] = None) -> bool:
    """
    Initialize SQLite Write-Ahead Logging (WAL) mode for file-backed databases.

    Guarantees:
    - Only attempts WAL on SQLite engines.
    - Safely skips in-memory databases (e.g. 'sqlite:///:memory:').
    - Returns True if WAL mode was successfully enabled.
    - Returns False if skipped (non-SQLite or in-memory).
    - Logs errors and raises if SQLite explicitly fails to set WAL on a file-backed DB.
    """
    url_str = database_url or str(target_engine.url)
    if not url_str.startswith("sqlite"):
        return False

    url_lower = url_str.lower()
    if ":memory:" in url_lower or url_lower == "sqlite://" or url_lower == "sqlite:///:memory:":
        logger.debug("Skipping WAL initialization for in-memory SQLite database.")
        return False

    try:
        with target_engine.connect() as conn:
            result = conn.execute(text("PRAGMA journal_mode = WAL;"))
            mode = result.scalar()
            if mode and str(mode).lower() == "wal":
                logger.info("SQLite WAL mode successfully initialized (journal_mode=%s).", mode)
                return True
            else:
                logger.warning(
                    "SQLite did not switch to WAL mode (journal_mode=%s). Operating in default mode.", mode
                )
                return False
    except Exception as exc:
        logger.error("Failed to initialize SQLite WAL mode: %s", exc)
        raise


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    """Shared declarative base for all ORM models."""


def get_db():
    """FastAPI dependency: yields a DB session and closes it afterwards."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


