"""Tests for bounded asynchronous scan worker and execution protection (Phase 10B-2B1)."""
import threading
import time
from unittest.mock import MagicMock, patch
import pytest
import httpx
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.db.database import Base, configure_sqlite_connection, init_sqlite_wal
from app.main import app
from app.models.repository import Repository
from app.models.scan import Scan
from app.schemas.scan import ScanStatus
from app.services.scan_queue import (
    ScanQueueManager,
    ScanQueueError,
    ScanQueueFullError,
    DuplicateScanError,
    scan_queue,
)
from app.services.scan_service import execute_scan_pipeline, recover_abandoned_scans
from tests.conftest import TestingSessionLocal


# ── Helpers ──────────────────────────────────────────────────────────────────

def _create_repo(name: str = "test-queue-repo") -> int:
    db = TestingSessionLocal()
    try:
        repo = Repository(
            owner="testowner",
            name=name,
            github_url=f"https://github.com/testowner/{name}",
        )
        db.add(repo)
        db.commit()
        db.refresh(repo)
        return repo.id
    finally:
        db.close()


def _create_scan(repo_id: int, status: str = ScanStatus.QUEUED.value) -> int:
    db = TestingSessionLocal()
    try:
        scan = Scan(repository_id=repo_id, status=status)
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan.id
    finally:
        db.close()


# ── Unit Tests: Worker & Queue Lifecycle ──────────────────────────────────────

def test_worker_creates_and_closes_independent_session():
    """1 & 2. Verify worker creates an independent session and always closes it."""
    mock_session = MagicMock(spec=Session)
    mock_factory = MagicMock(return_value=mock_session)

    queue = ScanQueueManager(max_pending=5, session_factory=mock_factory)
    worker_done = threading.Event()

    def fake_pipeline(scan_id, db):
        worker_done.set()

    with patch("app.services.scan_queue.execute_scan_pipeline", side_effect=fake_pipeline):
        queue.submit(101)
        assert worker_done.wait(timeout=3.0), "Worker did not execute in time."

    queue.shutdown(wait=True)
    assert mock_factory.called, "Worker did not instantiate session from factory."
    assert mock_session.close.called, "Worker did not close the database session."


def test_max_concurrent_worker_execution_is_one():
    """3. Verify maximum concurrent worker execution is strictly one."""
    active_count = 0
    max_active_seen = 0
    lock = threading.Lock()
    all_done = threading.Event()
    completed_scans = []

    queue = ScanQueueManager(max_pending=5, session_factory=TestingSessionLocal)

    def slow_pipeline(scan_id, db):
        nonlocal active_count, max_active_seen
        with lock:
            active_count += 1
            if active_count > max_active_seen:
                max_active_seen = active_count
        time.sleep(0.05)
        with lock:
            active_count -= 1
            completed_scans.append(scan_id)
            if len(completed_scans) == 3:
                all_done.set()

    with patch("app.services.scan_queue.execute_scan_pipeline", side_effect=slow_pipeline):
        queue.submit(1)
        queue.submit(2)
        queue.submit(3)
        assert all_done.wait(timeout=5.0), "Scans did not complete in time."

    queue.shutdown(wait=True)
    assert max_active_seen == 1, f"Expected strictly sequential execution, saw max concurrency: {max_active_seen}"
    assert completed_scans == [1, 2, 3]


def test_pending_queue_capacity_enforced():
    """4. Verify pending queue capacity is strictly enforced and raises ScanQueueFullError."""
    worker_started = threading.Event()
    release_worker = threading.Event()

    queue = ScanQueueManager(max_pending=2, session_factory=TestingSessionLocal)

    def blocking_pipeline(scan_id, db):
        worker_started.set()
        release_worker.wait(timeout=5.0)

    with patch("app.services.scan_queue.execute_scan_pipeline", side_effect=blocking_pipeline):
        # Scan 1: starts executing immediately (running: 1, pending: 0)
        queue.submit(1)
        assert worker_started.wait(timeout=3.0)

        # Scan 2: enters pending queue (1/2)
        queue.submit(2)
        assert queue.pending_count == 1

        # Scan 3: enters pending queue (2/2 - full)
        queue.submit(3)
        assert queue.pending_count == 2

        # Scan 4: exceeds capacity (must raise ScanQueueFullError)
        with pytest.raises(ScanQueueFullError, match="Scan queue is full"):
            queue.submit(4)

        # Release worker to complete all tasks
        release_worker.set()

        # Keep shutdown inside mock context so all queued tasks drain while mocked
        queue.shutdown(wait=True)


def test_queue_reservations_released_after_success_and_exception():
    """5. Verify queue capacity reservations are cleanly released on both success and exception."""
    queue = ScanQueueManager(max_pending=2, session_factory=TestingSessionLocal)
    task1_done = threading.Event()
    task2_done = threading.Event()

    def pipeline_switcher(scan_id, db):
        if scan_id == 1:
            task1_done.set()
        else:
            task2_done.set()
            raise RuntimeError("Simulated unhandled scanner exception")

    with patch("app.services.scan_queue.execute_scan_pipeline", side_effect=pipeline_switcher):
        # Success task
        queue.submit(1)
        assert task1_done.wait(timeout=3.0)
        assert queue.wait_for_idle(timeout=3.0)
        assert queue.pending_count == 0
        assert queue.running_count == 0

        # Exception task
        queue.submit(2)
        assert task2_done.wait(timeout=3.0)
        assert queue.wait_for_idle(timeout=3.0)
        assert queue.pending_count == 0
        assert queue.running_count == 0

    queue.shutdown(wait=True)


def test_duplicate_scan_submission_rejected():
    """6. Verify submitting an already queued or running scan raises DuplicateScanError."""
    worker_started = threading.Event()
    release_worker = threading.Event()

    queue = ScanQueueManager(max_pending=5, session_factory=TestingSessionLocal)

    def blocking_pipeline(scan_id, db):
        worker_started.set()
        release_worker.wait(timeout=5.0)

    with patch("app.services.scan_queue.execute_scan_pipeline", side_effect=blocking_pipeline):
        queue.submit(99)
        assert worker_started.wait(timeout=3.0)

        # Attempt to submit scan 99 again while it is running
        with pytest.raises(DuplicateScanError, match="already queued or actively running"):
            queue.submit(99)

        release_worker.set()

    queue.shutdown(wait=True)


def test_completed_and_failed_scans_cannot_be_executed_again():
    """7. Verify database guard prevents re-executing completed, failed, or running scans."""
    repo_id = _create_repo("guard-test-repo")
    completed_scan_id = _create_scan(repo_id, status=ScanStatus.COMPLETED.value)
    failed_scan_id = _create_scan(repo_id, status=ScanStatus.FAILED.value)
    running_scan_id = _create_scan(repo_id, status=ScanStatus.RUNNING.value)

    db = TestingSessionLocal()
    try:
        # Mock scanner execution to ensure it is never called
        with patch("app.services.scan_service.retrieve_repository_snapshot") as mock_snapshot:
            # Re-running completed scan must be a no-op returning completed scan
            res1 = execute_scan_pipeline(completed_scan_id, db)
            assert res1.status == ScanStatus.COMPLETED.value
            assert not mock_snapshot.called

            # Re-running failed scan must be a no-op returning failed scan
            res2 = execute_scan_pipeline(failed_scan_id, db)
            assert res2.status == ScanStatus.FAILED.value
            assert not mock_snapshot.called

            # Re-running running scan must be a no-op returning running scan
            res3 = execute_scan_pipeline(running_scan_id, db)
            assert res3.status == ScanStatus.RUNNING.value
            assert not mock_snapshot.called
    finally:
        db.close()


def test_atomic_scan_execution_guard_single_winner(tmp_path):
    """
    Verify conditional database update prevents two concurrent executions of the same queued scan.
    
    Uses an isolated file-backed SQLite database with independent connections per worker thread,
    verifying true database-level atomic guard behavior under concurrent racing threads.
    """
    db_file = tmp_path / "test_atomic_guard.db"
    db_url = f"sqlite:///{db_file}"
    dedicated_engine = create_engine(db_url, connect_args={"check_same_thread": False})

    @event.listens_for(dedicated_engine, "connect")
    def _test_sqlite_connect_listener(dbapi_connection, connection_record):
        configure_sqlite_connection(dbapi_connection, connection_record)

    init_sqlite_wal(dedicated_engine, db_url)
    Base.metadata.create_all(bind=dedicated_engine)
    DedicatedSessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=dedicated_engine)

    # Seed repository and queued scan in the dedicated database
    init_db = DedicatedSessionFactory()
    try:
        repo = Repository(
            owner="testowner",
            name="atomic-guard-repo",
            github_url="https://github.com/testowner/atomic-guard-repo",
        )
        init_db.add(repo)
        init_db.commit()
        init_db.refresh(repo)

        scan = Scan(repository_id=repo.id, status=ScanStatus.QUEUED.value)
        init_db.add(scan)
        init_db.commit()
        init_db.refresh(scan)
        scan_id = scan.id
    finally:
        init_db.close()

    start_gate = threading.Event()
    results = []
    thread_exceptions = []
    snapshot_counter_lock = threading.Lock()
    snapshot_calls = []

    def mock_retrieve_snapshot(*args, **kwargs):
        with snapshot_counter_lock:
            snapshot_calls.append(kwargs.get("canonical_url") or (args[0] if args else None))
        return "f" * 40

    def run_candidate():
        try:
            # Wait at gate before establishing connection/session to ensure racing entry
            if not start_gate.wait(timeout=3.0):
                raise TimeoutError("Start gate timed out waiting for release")
            db = DedicatedSessionFactory()
            try:
                res = execute_scan_pipeline(scan_id, db)
                results.append(res)
            finally:
                db.close()
        except Exception as exc:
            thread_exceptions.append(exc)

    try:
        with patch("app.services.scan_service.retrieve_repository_snapshot", side_effect=mock_retrieve_snapshot), \
             patch("app.scanners.semgrep.SemgrepAdapter.is_available", return_value=False), \
             patch("app.scanners.osv.OSVScannerAdapter.is_available", return_value=False), \
             patch("app.scanners.gitleaks.GitleaksAdapter.is_available", return_value=False):

            t1 = threading.Thread(target=run_candidate, name="CandidateThread-1")
            t2 = threading.Thread(target=run_candidate, name="CandidateThread-2")
            t1.start()
            t2.start()

            # Release both threads simultaneously to race for the atomic update
            start_gate.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            # Assert both threads terminated within bounded timeout
            assert not t1.is_alive(), "CandidateThread-1 did not terminate within bounded timeout"
            assert not t2.is_alive(), "CandidateThread-2 did not terminate within bounded timeout"

        # Assert no unexpected exceptions occurred in either candidate thread
        assert not thread_exceptions, f"Unexpected thread exceptions: {thread_exceptions}"
        assert len(results) == 2, f"Expected exactly 2 results from candidate threads, got {len(results)}"

        # Assert retrieve_repository_snapshot (which is only reached after atomic guard succeeds) was called exactly once
        assert len(snapshot_calls) == 1, (
            f"Expected pipeline to execute exactly once (1 snapshot call), but got {len(snapshot_calls)}"
        )

        # Assert final status reached a terminal state in the dedicated database
        verify_db = DedicatedSessionFactory()
        try:
            final_scan = verify_db.query(Scan).filter(Scan.id == scan_id).first()
            assert final_scan is not None
            assert final_scan.status in (ScanStatus.COMPLETED.value, ScanStatus.FAILED.value), (
                f"Expected terminal state, got {final_scan.status}"
            )
            # Ensure the scan did not fail due to an unexpected TypeError or internal pipeline error
            if final_scan.status == ScanStatus.FAILED.value:
                assert "TypeError" not in (final_scan.sanitized_error or ""), (
                    f"Scan unexpectedly failed with error: {final_scan.sanitized_error}"
                )
        finally:
            verify_db.close()
    finally:
        dedicated_engine.dispose()


def test_shutdown_clears_pending_reservations():
    """Verify shutdown cancels pending futures and immediately clears pending scan reservations."""
    worker_started = threading.Event()
    release_worker = threading.Event()

    queue = ScanQueueManager(max_pending=5, session_factory=TestingSessionLocal)

    def blocking_pipeline(scan_id, db):
        worker_started.set()
        release_worker.wait(timeout=5.0)

    with patch("app.services.scan_queue.execute_scan_pipeline", side_effect=blocking_pipeline):
        # Scan 1 starts and blocks the single worker thread
        queue.submit(1001)
        assert worker_started.wait(timeout=3.0)

        # Scan 2 enters pending queue
        queue.submit(1002)
        assert queue.pending_count == 1
        assert queue.is_active(1002)

        # Shutdown with wait=False cancels unstarted futures and clears pending reservations
        queue.shutdown(wait=False)
        assert queue.pending_count == 0
        assert not queue.is_active(1002)

        # Clean up worker thread
        release_worker.set()


def test_startup_recovery_marks_abandoned_scans_failed_and_preserves_completed():
    """8 & 9. Verify startup recovery marks queued/running scans FAILED and preserves completed/failed."""
    repo_id = _create_repo("recovery-test-repo")
    queued_id = _create_scan(repo_id, status=ScanStatus.QUEUED.value)
    running_id = _create_scan(repo_id, status=ScanStatus.RUNNING.value)
    completed_id = _create_scan(repo_id, status=ScanStatus.COMPLETED.value)
    failed_id = _create_scan(repo_id, status=ScanStatus.FAILED.value)

    # Set custom commit SHA and existing error for historical checks
    db = TestingSessionLocal()
    try:
        c_scan = db.query(Scan).filter(Scan.id == completed_id).first()
        c_scan.commit_sha = "historical-sha"
        f_scan = db.query(Scan).filter(Scan.id == failed_id).first()
        f_scan.sanitized_error = "Historical failure message."
        db.commit()

        # Run startup recovery
        recovered = recover_abandoned_scans(db)
        assert recovered == 2

        # Verify queued scan transitioned to failed
        q = db.query(Scan).filter(Scan.id == queued_id).first()
        assert q.status == ScanStatus.FAILED.value
        assert q.sanitized_error == "Scan interrupted by server restart."
        assert q.completed_at is not None

        # Verify running scan transitioned to failed
        r = db.query(Scan).filter(Scan.id == running_id).first()
        assert r.status == ScanStatus.FAILED.value
        assert r.sanitized_error == "Scan interrupted by server restart."
        assert r.completed_at is not None

        # Verify historical completed and failed scans were untouched
        c = db.query(Scan).filter(Scan.id == completed_id).first()
        assert c.status == ScanStatus.COMPLETED.value
        assert c.commit_sha == "historical-sha"

        f = db.query(Scan).filter(Scan.id == failed_id).first()
        assert f.status == ScanStatus.FAILED.value
        assert f.sanitized_error == "Historical failure message."
    finally:
        db.close()


# ── Integration Tests: Scan Trigger API & Queue Behavior ──────────────────────

@pytest.mark.anyio
async def test_api_returns_queued_state_immediately():
    """10. Verify POST /repositories/{id}/scans returns HTTP 201 with queued state immediately."""
    repo_id = _create_repo("api-queued-repo")
    worker_started = threading.Event()
    release_worker = threading.Event()

    def blocking_pipeline(scan_id, db):
        worker_started.set()
        release_worker.wait(timeout=5.0)

    with patch("app.services.scan_queue.execute_scan_pipeline", side_effect=blocking_pipeline):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                f"/api/v1/repositories/{repo_id}/scans",
                json={"trigger_immediately": True},
            )

            assert resp.status_code == 201
            data = resp.json()
            assert data["status"] == "queued"
            assert data["repository_id"] == repo_id
            assert "id" in data

            # Confirm background worker was invoked while client and app lifespan are active
            assert worker_started.wait(timeout=3.0)
            release_worker.set()

        scan_queue.wait_for_idle(timeout=5.0)


@pytest.mark.anyio
async def test_api_queue_full_returns_503_and_leaves_no_orphaned_scan():
    """11. Verify queue capacity exhaustion returns HTTP 503 and leaves no orphaned queued scan in DB."""
    repo_id = _create_repo("queue-full-repo")

    with patch.object(scan_queue, "submit", side_effect=ScanQueueFullError("Queue capacity reached.")):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                f"/api/v1/repositories/{repo_id}/scans",
                json={"trigger_immediately": True},
            )

        assert resp.status_code == 503
        assert "currently full" in resp.json()["detail"].lower()

    # Verify no orphaned scan record was left in database
    db = TestingSessionLocal()
    try:
        scans = db.query(Scan).filter(Scan.repository_id == repo_id).all()
        assert len(scans) == 0, f"Expected 0 scans, found orphaned scan records: {scans}"
    finally:
        db.close()


@pytest.mark.anyio
async def test_api_trigger_immediately_false_remains_compatible():
    """12. Verify trigger_immediately=False creates scan without submitting to queue."""
    repo_id = _create_repo("trigger-false-repo")

    with patch.object(scan_queue, "submit") as mock_submit:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.post(
                f"/api/v1/repositories/{repo_id}/scans",
                json={"trigger_immediately": False},
            )

        assert resp.status_code == 201
        data = resp.json()
        assert data["status"] == "queued"
        assert not mock_submit.called, "Worker submit should not be called when trigger_immediately=False."


# ── Tests: Worker Session Failure & Robust Cleanup (SEC-Q01) ─────────────────

def test_worker_session_factory_exception_cleans_up_tracking():
    """13. Verify session factory raising an exception does not leak running scan ID."""
    mock_factory = MagicMock(side_effect=RuntimeError("Simulated DB connection failure"))
    queue = ScanQueueManager(max_pending=5, session_factory=mock_factory)

    queue.submit(501)
    # Ensure worker completes and tracking is cleaned up
    assert queue.wait_for_idle(timeout=3.0), "Worker did not finish in time after factory failure."
    assert queue.running_count == 0
    assert queue.pending_count == 0
    assert not queue.is_active(501)

    queue.shutdown(wait=True)


def test_worker_session_factory_exception_attempts_safe_failure_marking():
    """14. Verify session factory failure attempts to mark scan FAILED via fallback session."""
    repo_id = _create_repo("factory-fail-repo")
    scan_id = _create_scan(repo_id, status=ScanStatus.QUEUED.value)

    call_count = 0

    def flaky_factory():
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise RuntimeError("Primary session factory crashed")
        return TestingSessionLocal()

    queue = ScanQueueManager(max_pending=5, session_factory=flaky_factory)

    queue.submit(scan_id)
    assert queue.wait_for_idle(timeout=3.0), "Worker did not complete in time."
    assert queue.running_count == 0
    assert queue.pending_count == 0
    assert not queue.is_active(scan_id)

    db = TestingSessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        assert scan is not None
        assert scan.status == ScanStatus.FAILED.value
        assert "Worker session creation failure: RuntimeError" in scan.sanitized_error
        assert scan.completed_at is not None
    finally:
        db.close()

    queue.shutdown(wait=True)


def test_worker_session_factory_failure_preserves_terminal_state():
    """15. Verify session factory failure does not overwrite already completed scans."""
    repo_id = _create_repo("preserve-terminal-repo")
    scan_id = _create_scan(repo_id, status=ScanStatus.COMPLETED.value)

    mock_factory = MagicMock(side_effect=RuntimeError("Simulated factory failure"))
    queue = ScanQueueManager(max_pending=5, session_factory=mock_factory)

    queue.submit(scan_id)
    assert queue.wait_for_idle(timeout=3.0)
    assert queue.running_count == 0
    assert not queue.is_active(scan_id)

    db = TestingSessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        assert scan is not None
        assert scan.status == ScanStatus.COMPLETED.value
    finally:
        db.close()

    queue.shutdown(wait=True)


def test_worker_session_close_exception_cleans_up_tracking():
    """16. Verify session.close() exception in finally does not prevent running scan cleanup."""
    mock_session = MagicMock(spec=Session)
    mock_session.close.side_effect = RuntimeError("Failed to close DB session")
    mock_factory = MagicMock(return_value=mock_session)

    queue = ScanQueueManager(max_pending=5, session_factory=mock_factory)

    with patch("app.services.scan_queue.execute_scan_pipeline") as mock_pipeline:
        queue.submit(601)
        assert queue.wait_for_idle(timeout=3.0), "Worker did not complete in time."
        assert mock_pipeline.called

    assert queue.running_count == 0
    assert queue.pending_count == 0
    assert not queue.is_active(601)

    queue.shutdown(wait=True)


def test_worker_pipeline_exception_cleans_up_tracking_and_records_failure():
    """17. Verify unhandled pipeline exception marks scan FAILED and releases tracking cleanly."""
    repo_id = _create_repo("pipeline-fail-repo")
    scan_id = _create_scan(repo_id, status=ScanStatus.QUEUED.value)

    queue = ScanQueueManager(max_pending=5, session_factory=TestingSessionLocal)

    with patch(
        "app.services.scan_queue.execute_scan_pipeline",
        side_effect=RuntimeError("Critical scan failure"),
    ):
        queue.submit(scan_id)
        assert queue.wait_for_idle(timeout=3.0), "Worker did not finish in time."

    assert queue.running_count == 0
    assert queue.pending_count == 0
    assert not queue.is_active(scan_id)

    db = TestingSessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        assert scan is not None
        assert scan.status == ScanStatus.FAILED.value
        assert "Worker execution failure: RuntimeError" in scan.sanitized_error
        assert scan.completed_at is not None
    finally:
        db.close()

    queue.shutdown(wait=True)

