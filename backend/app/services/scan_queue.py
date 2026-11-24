"""Bounded in-process asynchronous scan queue worker."""
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.database import SessionLocal
from app.services.scan_service import execute_scan_pipeline

logger = logging.getLogger(__name__)


class ScanQueueError(Exception):
    """Base exception for scan queue operations."""
    pass


class ScanQueueFullError(ScanQueueError):
    """Raised when the scan queue has reached maximum pending capacity."""
    pass


class DuplicateScanError(ScanQueueError):
    """Raised when a scan is already queued or currently running."""
    pass


class ScanQueueManager:
    """
    Thread-safe, bounded in-process background worker for scan execution.

    Guarantees:
    - Single worker thread execution (max_workers=1) ensuring sequential scans and
      preventing SQLite multi-writer lock contention or host CPU exhaustion.
    - Explicitly bounded pending capacity (default: settings.max_pending_scans).
    - Rejection of duplicate scan submissions.
    - Dedicated, independent SQLAlchemy session lifecycle per worker execution.
    - Capacity reservations released on success, error, or submission rejection.
    - Safe graceful shutdown handling.
    """

    def __init__(
        self,
        max_pending: Optional[int] = None,
        session_factory: Optional[Callable[[], Session]] = None,
    ):
        self.max_pending = max_pending or settings.max_pending_scans
        self._session_factory = session_factory or SessionLocal
        self._lock = threading.Lock()
        self._pending_scan_ids: set[int] = set()
        self._running_scan_ids: set[int] = set()
        self._executor: Optional[ThreadPoolExecutor] = None
        self._is_shutdown = False

    def start(self) -> None:
        """Initialize or re-initialize the worker thread pool."""
        with self._lock:
            if self._executor is None or self._is_shutdown:
                self._executor = ThreadPoolExecutor(
                    max_workers=1,
                    thread_name_prefix="securepulse_scan_worker",
                )
                self._is_shutdown = False
                logger.info("Scan queue worker started (max_workers=1, max_pending=%d).", self.max_pending)

    def submit(self, scan_id: int) -> None:
        """
        Submit a scan ID to the bounded queue for asynchronous background execution.

        Raises:
        - ScanQueueError: If the queue is shut down.
        - DuplicateScanError: If the scan ID is already pending or actively executing.
        - ScanQueueFullError: If pending queue capacity has been reached.
        """
        with self._lock:
            if self._is_shutdown:
                raise ScanQueueError("Scan queue is shut down and cannot accept new tasks.")

            if scan_id in self._pending_scan_ids or scan_id in self._running_scan_ids:
                raise DuplicateScanError(f"Scan {scan_id} is already queued or actively running.")

            if len(self._pending_scan_ids) >= self.max_pending:
                raise ScanQueueFullError(
                    f"Scan queue is full ({len(self._pending_scan_ids)}/{self.max_pending} pending)."
                )

            # Lazy start executor if not started
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=1,
                    thread_name_prefix="securepulse_scan_worker",
                )

            self._pending_scan_ids.add(scan_id)

            try:
                self._executor.submit(self._worker_wrapper, scan_id)
                logger.info("Scan %d enqueued for background execution (pending=%d).", scan_id, len(self._pending_scan_ids))
            except Exception as exc:
                self._pending_scan_ids.discard(scan_id)
                logger.error("Failed to submit scan %d to thread pool: %s", scan_id, exc)
                raise ScanQueueError(f"Failed to submit scan to worker: {exc}") from exc

    def _mark_scan_failed_safely(self, scan_id: int, error_msg: str) -> None:
        """
        Best-effort attempt to mark a scan as failed in the database
        when the worker encounters a session creation or unexpected fatal failure.
        Ensures scans that have already reached a terminal state are never overwritten.
        """
        from app.models.scan import Scan
        from app.schemas.scan import ScanStatus
        from datetime import datetime, timezone

        factories = [self._session_factory]
        if self._session_factory is not SessionLocal:
            factories.append(SessionLocal)

        for factory in factories:
            if factory is None:
                continue
            session: Optional[Session] = None
            try:
                session = factory()
                target = session.query(Scan).filter(Scan.id == scan_id).first()
                if target and target.status in (ScanStatus.QUEUED.value, ScanStatus.RUNNING.value):
                    target.status = ScanStatus.FAILED.value
                    target.completed_at = datetime.now(timezone.utc)
                    target.sanitized_error = error_msg
                    session.commit()
                    return
            except Exception as mark_err:
                if session is not None:
                    try:
                        session.rollback()
                    except Exception:
                        pass
                logger.warning(
                    "Best-effort failure recovery attempt failed for scan %d: %s",
                    scan_id,
                    type(mark_err).__name__,
                )
            finally:
                if session is not None:
                    try:
                        session.close()
                    except Exception:
                        pass

    def _worker_wrapper(self, scan_id: int) -> None:
        """Worker thread entry point executing the scan in an isolated database session."""
        with self._lock:
            self._pending_scan_ids.discard(scan_id)
            self._running_scan_ids.add(scan_id)

        logger.info("Worker thread started execution for scan %d.", scan_id)
        db: Optional[Session] = None
        try:
            try:
                db = self._session_factory()
            except Exception as factory_exc:
                logger.error(
                    "Worker failed to create database session for scan %d: %s",
                    scan_id,
                    type(factory_exc).__name__,
                    exc_info=True,
                )
                self._mark_scan_failed_safely(
                    scan_id,
                    error_msg=f"Worker session creation failure: {type(factory_exc).__name__}",
                )
                return

            try:
                execute_scan_pipeline(scan_id, db)
            except Exception as exc:
                try:
                    db.rollback()
                except Exception as rb_err:
                    logger.warning("Error rolling back session for scan %d: %s", scan_id, rb_err)

                logger.error(
                    "Unhandled exception in background worker for scan %d: %s",
                    scan_id, exc, exc_info=True
                )
                # Surface worker failure to database so scan does not stay permanently queued/running
                try:
                    from app.models.scan import Scan
                    from app.schemas.scan import ScanStatus
                    from datetime import datetime, timezone
                    failed_scan = db.query(Scan).filter(Scan.id == scan_id).first()
                    if failed_scan and failed_scan.status in (ScanStatus.QUEUED.value, ScanStatus.RUNNING.value):
                        failed_scan.status = ScanStatus.FAILED.value
                        failed_scan.completed_at = datetime.now(timezone.utc)
                        failed_scan.sanitized_error = f"Worker execution failure: {type(exc).__name__}"
                        db.commit()
                except Exception as recover_err:
                    try:
                        db.rollback()
                    except Exception:
                        pass
                    logger.error("Failed to mark scan %d as failed after worker error: %s", scan_id, recover_err)
        finally:
            if db is not None:
                try:
                    db.close()
                except Exception as close_err:
                    logger.warning("Error closing database session for scan %d: %s", scan_id, close_err)

            with self._lock:
                self._running_scan_ids.discard(scan_id)
            logger.info("Worker thread finished execution for scan %d.", scan_id)

    def shutdown(self, wait: bool = False) -> None:
        """
        Stop accepting new tasks and shut down the executor.

        Behavior and Limitations:
        - Sets _is_shutdown=True to reject any future submissions immediately.
        - Clears pending scan reservations, as cancel_futures=True cancels unstarted jobs.
        - When wait=False, cancel_futures=True cancels pending tasks in the executor queue.
        - CRITICAL REALITY: Python threads and active scanner subprocesses already executing
          are NOT abruptly terminated by shutdown(wait=False). They continue until normal
          completion or until the host process terminates.
        - If the process terminates while a scan is running, the scan remains in 'running'
          (or 'queued') in SQLite, and is safely recovered (marked failed with a restart
          notice) on the subsequent application startup.
        """
        with self._lock:
            self._is_shutdown = True
            self._pending_scan_ids.clear()
            executor = self._executor
            self._executor = None

        if executor is not None:
            logger.info("Shutting down scan queue worker (wait=%s)...", wait)
            try:
                executor.shutdown(wait=wait, cancel_futures=True)
            except TypeError:
                # Python < 3.9 fallback if cancel_futures is unsupported
                executor.shutdown(wait=wait)
            logger.info("Scan queue worker shutdown complete.")

    def reset(self, wait: bool = True) -> None:
        """
        Reset queue for test isolation.
        Drains and shuts down active worker, clearing all pending/running state,
        and resets _is_shutdown so the queue is fully functional for the next test.
        """
        with self._lock:
            self._is_shutdown = True
            self._pending_scan_ids.clear()
            executor = self._executor
            self._executor = None

        if executor is not None:
            try:
                executor.shutdown(wait=wait, cancel_futures=True)
            except TypeError:
                executor.shutdown(wait=wait)

        with self._lock:
            self._running_scan_ids.clear()
            self._is_shutdown = False

        self.start()

    def wait_for_scan(self, scan_id: int, timeout: float = 5.0) -> bool:
        """Wait until a specific scan has completed execution (no longer pending or running)."""
        import time
        end_time = time.time() + timeout
        while time.time() < end_time:
            with self._lock:
                if scan_id not in self._pending_scan_ids and scan_id not in self._running_scan_ids:
                    return True
            time.sleep(0.01)
        return False

    def wait_for_idle(self, timeout: float = 5.0) -> bool:
        """Wait until all pending and running scans have finished execution."""
        import time
        end_time = time.time() + timeout
        while time.time() < end_time:
            with self._lock:
                if not self._pending_scan_ids and not self._running_scan_ids:
                    return True
            time.sleep(0.01)
        return False

    def set_session_factory(self, factory: Callable[[], Session]) -> None:
        """Configure session factory. Intended for test fixtures."""
        with self._lock:
            self._session_factory = factory

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending_scan_ids)

    @property
    def running_count(self) -> int:
        with self._lock:
            return len(self._running_scan_ids)

    def is_active(self, scan_id: int) -> bool:
        with self._lock:
            return scan_id in self._pending_scan_ids or scan_id in self._running_scan_ids


# Global singleton queue manager
scan_queue = ScanQueueManager()

