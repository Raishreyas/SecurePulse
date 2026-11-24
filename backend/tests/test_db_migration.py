"""Unit tests for SQLite database schema migrations (Phase 7 Issue 3)."""
import pytest
from sqlalchemy import create_engine, inspect, text
from app.db.migrations import (
    ensure_findings_fingerprint_column,
    ensure_scan_scanner_columns,
    ensure_scan_findings_count_column,
)
from app.db.database import Base


def test_migration_upgrades_legacy_findings_table(tmp_path):
    """A legacy findings table created without the fingerprint column is upgraded safely."""
    test_db_path = tmp_path / "legacy.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    # 1. Create a legacy findings table mimicking pre-Phase 7 schema (no fingerprint column)
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY,
                status VARCHAR(20)
            )
        """))
        conn.execute(text("""
            CREATE TABLE findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                scanner_name VARCHAR(50),
                rule_id VARCHAR(255),
                message TEXT,
                severity VARCHAR(20),
                file_path VARCHAR(1024)
            )
        """))
        # Insert a pre-existing finding record
        conn.execute(text("""
            INSERT INTO findings (scan_id, scanner_name, rule_id, message, severity, file_path)
            VALUES (1, 'semgrep', 'test-rule', 'Test msg', 'high', 'src/legacy.py')
        """))

    # Verify column does NOT exist before migration
    inspector = inspect(engine)
    cols_before = [c["name"] for c in inspector.get_columns("findings")]
    assert "fingerprint" not in cols_before

    # 2. Run migration
    ensure_findings_fingerprint_column(engine)

    # 3. Verify column and index now exist
    inspector = inspect(engine)
    cols_after = [c["name"] for c in inspector.get_columns("findings")]
    assert "fingerprint" in cols_after

    # 4. Verify existing record remained intact
    with engine.connect() as conn:
        res = conn.execute(text("SELECT id, scanner_name, rule_id, fingerprint FROM findings")).fetchone()
        assert res[0] == 1
        assert res[1] == "semgrep"
        assert res[2] == "test-rule"
        assert res[3] is None  # existing row safely has NULL fingerprint

    # 5. Verify running migration twice succeeds idempotently
    ensure_findings_fingerprint_column(engine)
    cols_twice = [c["name"] for c in inspect(engine).get_columns("findings")]
    assert "fingerprint" in cols_twice


def test_migration_on_fresh_database(tmp_path):
    """Running migration on fresh database with all tables works without errors."""
    test_db_path = tmp_path / "fresh.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    # Tables don't exist yet -> migration does nothing safely
    ensure_findings_fingerprint_column(engine)

    # Create all tables via metadata
    Base.metadata.create_all(bind=engine)

    # Run migration on freshly created tables
    ensure_findings_fingerprint_column(engine)

    inspector = inspect(engine)
    cols = [c["name"] for c in inspector.get_columns("findings")]
    assert "fingerprint" in cols


def test_migration_adds_missing_scan_scanner_columns(tmp_path):
    """An existing scans table missing both scanner_name and scanner_status is upgraded safely."""
    test_db_path = tmp_path / "legacy_scans.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    # 1. Create a legacy scans table missing both scanner_name and scanner_status
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repository_id INTEGER NOT NULL,
                status VARCHAR(20) NOT NULL,
                findings_count INTEGER DEFAULT 0
            )
        """))
        # Insert pre-existing scan records
        conn.execute(text("""
            INSERT INTO scans (repository_id, status, findings_count)
            VALUES (1, 'completed', 4)
        """))

    # Verify columns do not exist before migration
    inspector = inspect(engine)
    cols_before = {c["name"]: str(c["type"]) for c in inspector.get_columns("scans")}
    assert "scanner_name" not in cols_before
    assert "scanner_status" not in cols_before

    # 2. Run migration
    ensure_scan_scanner_columns(engine)

    # 3. Verify columns now exist with appropriate types
    inspector = inspect(engine)
    cols_after = {c["name"]: str(c["type"]).upper() for c in inspector.get_columns("scans")}
    assert "scanner_name" in cols_after
    assert "VARCHAR(50)" in cols_after["scanner_name"]
    assert "scanner_status" in cols_after
    assert "VARCHAR(20)" in cols_after["scanner_status"]

    # 4. Verify existing record remained intact with NULL for newly added columns
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT id, repository_id, status, findings_count, scanner_name, scanner_status FROM scans")
        ).fetchone()
        assert row[0] == 1
        assert row[1] == 1
        assert row[2] == "completed"
        assert row[3] == 4
        assert row[4] is None
        assert row[5] is None


def test_migration_partial_missing_scanner_status_only(tmp_path):
    """When only scanner_status is missing, scanner_status is added and existing scanner_name is untouched."""
    test_db_path = tmp_path / "partial_status.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repository_id INTEGER NOT NULL,
                status VARCHAR(20) NOT NULL,
                scanner_name VARCHAR(50)
            )
        """))
        conn.execute(text("""
            INSERT INTO scans (repository_id, status, scanner_name)
            VALUES (1, 'completed', 'custom-semgrep')
        """))

    inspector = inspect(engine)
    cols_before = [c["name"] for c in inspector.get_columns("scans")]
    assert "scanner_name" in cols_before
    assert "scanner_status" not in cols_before

    # Run migration
    ensure_scan_scanner_columns(engine)

    inspector = inspect(engine)
    cols_after = [c["name"] for c in inspector.get_columns("scans")]
    assert "scanner_name" in cols_after
    assert "scanner_status" in cols_after

    # Verify existing value for scanner_name was NOT overwritten
    with engine.connect() as conn:
        row = conn.execute(text("SELECT id, scanner_name, scanner_status FROM scans")).fetchone()
        assert row[0] == 1
        assert row[1] == "custom-semgrep"
        assert row[2] is None


def test_migration_partial_missing_scanner_name_only(tmp_path):
    """When only scanner_name is missing, scanner_name is added and existing scanner_status is untouched."""
    test_db_path = tmp_path / "partial_name.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repository_id INTEGER NOT NULL,
                status VARCHAR(20) NOT NULL,
                scanner_status VARCHAR(20)
            )
        """))
        conn.execute(text("""
            INSERT INTO scans (repository_id, status, scanner_status)
            VALUES (1, 'completed', 'success')
        """))

    inspector = inspect(engine)
    cols_before = [c["name"] for c in inspector.get_columns("scans")]
    assert "scanner_status" in cols_before
    assert "scanner_name" not in cols_before

    # Run migration
    ensure_scan_scanner_columns(engine)

    inspector = inspect(engine)
    cols_after = [c["name"] for c in inspector.get_columns("scans")]
    assert "scanner_name" in cols_after
    assert "scanner_status" in cols_after

    # Verify existing value for scanner_status was NOT overwritten
    with engine.connect() as conn:
        row = conn.execute(text("SELECT id, scanner_name, scanner_status FROM scans")).fetchone()
        assert row[0] == 1
        assert row[1] is None
        assert row[2] == "success"


def test_migration_idempotent_repeated_execution(tmp_path):
    """Running ensure_scan_scanner_columns repeatedly causes no errors and no duplicate columns."""
    test_db_path = tmp_path / "idempotent_scans.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                status VARCHAR(20) NOT NULL
            )
        """))

    # First run
    ensure_scan_scanner_columns(engine)
    cols_first = [c["name"] for c in inspect(engine).get_columns("scans")]
    assert "scanner_name" in cols_first
    assert "scanner_status" in cols_first

    # Second run
    ensure_scan_scanner_columns(engine)
    cols_second = [c["name"] for c in inspect(engine).get_columns("scans")]
    assert cols_second.count("scanner_name") == 1
    assert cols_second.count("scanner_status") == 1

    # Third run
    ensure_scan_scanner_columns(engine)
    cols_third = [c["name"] for c in inspect(engine).get_columns("scans")]
    assert cols_third.count("scanner_name") == 1
    assert cols_third.count("scanner_status") == 1


def test_migration_safe_when_scans_table_absent(tmp_path):
    """When the scans table does not exist in the database, the migration returns safely."""
    test_db_path = tmp_path / "no_scans.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    # Empty database with no tables
    ensure_scan_scanner_columns(engine)

    inspector = inspect(engine)
    assert "scans" not in inspector.get_table_names()


def test_migration_adds_missing_findings_count_column(tmp_path):
    """An existing scans table missing findings_count is upgraded with findings_count INTEGER NOT NULL DEFAULT 0."""
    test_db_path = tmp_path / "legacy_findings_count.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repository_id INTEGER NOT NULL,
                status VARCHAR(20) NOT NULL,
                scanner_name VARCHAR(50),
                scanner_status VARCHAR(20)
            )
        """))
        conn.execute(text("""
            INSERT INTO scans (repository_id, status, scanner_name, scanner_status)
            VALUES (2, 'completed', 'semgrep', 'success')
        """))

    inspector = inspect(engine)
    cols_before = [c["name"] for c in inspector.get_columns("scans")]
    assert "findings_count" not in cols_before

    # Run migration
    ensure_scan_findings_count_column(engine)

    # Inspect schema
    inspector = inspect(engine)
    cols_after = {c["name"]: c for c in inspector.get_columns("scans")}
    assert "findings_count" in cols_after

    fc_col = cols_after["findings_count"]
    assert str(fc_col["type"]).upper().startswith("INTEGER")
    assert fc_col["nullable"] is False
    assert fc_col["default"] == "0" or fc_col["default"] == 0 or "0" in str(fc_col["default"])

    # Verify existing record received 0 for findings_count and other values remain untouched
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT id, repository_id, status, scanner_name, scanner_status, findings_count FROM scans")
        ).fetchone()
        assert row[0] == 1
        assert row[1] == 2
        assert row[2] == "completed"
        assert row[3] == "semgrep"
        assert row[4] == "success"
        assert row[5] == 0


def test_migration_findings_count_preserves_existing_values(tmp_path):
    """When findings_count already exists, existing values are not overwritten."""
    test_db_path = tmp_path / "existing_findings_count.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                repository_id INTEGER NOT NULL,
                status VARCHAR(20) NOT NULL,
                findings_count INTEGER NOT NULL DEFAULT 0
            )
        """))
        conn.execute(text("""
            INSERT INTO scans (repository_id, status, findings_count)
            VALUES (3, 'completed', 15)
        """))

    ensure_scan_findings_count_column(engine)

    with engine.connect() as conn:
        row = conn.execute(text("SELECT id, findings_count FROM scans")).fetchone()
        assert row[0] == 1
        assert row[1] == 15


def test_migration_findings_count_idempotent(tmp_path):
    """Repeated execution of ensure_scan_findings_count_column is safe and creates no duplicate columns."""
    test_db_path = tmp_path / "idempotent_fc.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                status VARCHAR(20) NOT NULL
            )
        """))

    ensure_scan_findings_count_column(engine)
    ensure_scan_findings_count_column(engine)
    ensure_scan_findings_count_column(engine)

    cols = [c["name"] for c in inspect(engine).get_columns("scans")]
    assert cols.count("findings_count") == 1


def test_migration_findings_count_safe_when_scans_table_absent(tmp_path):
    """When scans table is absent, ensure_scan_findings_count_column returns safely."""
    test_db_path = tmp_path / "empty_db.db"
    db_url = f"sqlite:///{test_db_path}"
    engine = create_engine(db_url)

    ensure_scan_findings_count_column(engine)

    assert "scans" not in inspect(engine).get_table_names()



