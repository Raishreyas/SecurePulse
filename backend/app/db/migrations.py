"""Lightweight, idempotent database migrations for SecurePulse SQLite schemas."""
import logging
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

logger = logging.getLogger(__name__)


def ensure_findings_fingerprint_column(engine: Engine) -> None:
    """
    Idempotently check for and add the `findings.fingerprint` column and its index
    if missing on an existing SQLite database.

    Guarantees:
    - Safe to run on a new or existing database.
    - Idempotent: repeated runs never fail or duplicate columns.
    - Preserves existing finding records and tables.
    - Adds the fingerprint index if the column is added or if the index is missing.
    """
    inspector = inspect(engine)
    table_names = inspector.get_table_names()

    if "findings" not in table_names:
        # Table does not exist yet; Base.metadata.create_all() will create it with all columns
        return

    # Inspect existing columns in findings table
    columns = [col["name"] for col in inspector.get_columns("findings")]

    if "fingerprint" not in columns:
        logger.info("Migrating schema: adding missing 'fingerprint' column to 'findings' table.")
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE findings ADD COLUMN fingerprint VARCHAR(64)"))
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_findings_fingerprint ON findings (fingerprint)")
            )
        logger.info("Successfully added 'fingerprint' column and index to 'findings' table.")
    else:
        # Column already present; ensure index exists
        with engine.begin() as conn:
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_findings_fingerprint ON findings (fingerprint)")
            )


def ensure_scan_scanner_columns(engine: Engine) -> None:
    """
    Idempotently check for and add missing `scanner_name` and `scanner_status`
    columns to the `scans` table if missing on an existing SQLite database.

    Guarantees:
    - Safe to run on a new or existing database.
    - If `scans` table does not exist, returns safely.
    - Idempotent: repeated runs never fail or attempt to duplicate columns.
    - Preserves all existing scan records and data.
    - Supports partially migrated databases where only one column is missing.
    - Keeps columns nullable (consistent with ORM model definition).
    """
    inspector = inspect(engine)
    table_names = inspector.get_table_names()

    if "scans" not in table_names:
        # Table does not exist yet; Base.metadata.create_all() will create it with all columns
        return

    columns = [col["name"] for col in inspector.get_columns("scans")]

    missing_cols: list[tuple[str, str]] = []
    if "scanner_name" not in columns:
        missing_cols.append(("scanner_name", "VARCHAR(50)"))
    if "scanner_status" not in columns:
        missing_cols.append(("scanner_status", "VARCHAR(20)"))

    if not missing_cols:
        return

    with engine.begin() as conn:
        for col_name, col_type in missing_cols:
            logger.info("Migrating schema: adding missing '%s' column to 'scans' table.", col_name)
            conn.execute(text(f"ALTER TABLE scans ADD COLUMN {col_name} {col_type}"))
            logger.info("Successfully added '%s' column to 'scans' table.", col_name)


def ensure_scan_findings_count_column(engine: Engine) -> None:
    """
    Idempotently check for and add the missing `findings_count` column to the `scans` table
    with NOT NULL and default 0 if missing on an existing SQLite database.

    Guarantees:
    - Safe to run on a new or existing database.
    - If `scans` table does not exist, returns safely.
    - Idempotent: repeated runs never fail or attempt to duplicate columns.
    - Preserves all existing scan records and data; existing rows receive 0.
    - Does not overwrite existing findings_count values if column already present.
    """
    inspector = inspect(engine)
    table_names = inspector.get_table_names()

    if "scans" not in table_names:
        # Table does not exist yet; Base.metadata.create_all() will create it with all columns
        return

    columns = [col["name"] for col in inspector.get_columns("scans")]

    if "findings_count" not in columns:
        logger.info("Migrating schema: adding missing 'findings_count' column to 'scans' table.")
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE scans ADD COLUMN findings_count INTEGER NOT NULL DEFAULT 0"))
        logger.info("Successfully added 'findings_count' column to 'scans' table.")



