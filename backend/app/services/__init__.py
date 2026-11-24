"""Services package for SecurePulse.

Uses PEP 562 lazy attribute loading to avoid eager circular imports
between scanner adapters and scanning services.
"""
import importlib
from typing import Any

__all__ = [
    "safe_scan_workspace",
    "validate_safe_path",
    "check_workspace_bounds",
    "get_workspace_usage",
    "kill_process_tree",
    "cleanup_directory",
    "strip_bom_from_workspace",
    "MAX_WORKSPACE_BYTES",
    "MAX_WORKSPACE_FILES",
    "retrieve_repository_snapshot",
    "SnapshotRetrievalError",
    "execute_scan_pipeline",
    "recover_abandoned_scans",
    "persist_scan_findings",
    "FindingPersistenceError",
    "scan_queue",
    "ScanQueueError",
    "ScanQueueFullError",
    "DuplicateScanError",
]

_LAZY_EXPORTS = {
    "safe_scan_workspace": "app.services.workspace",
    "validate_safe_path": "app.services.workspace",
    "check_workspace_bounds": "app.services.workspace",
    "get_workspace_usage": "app.services.workspace",
    "kill_process_tree": "app.services.workspace",
    "cleanup_directory": "app.services.workspace",
    "strip_bom_from_workspace": "app.services.workspace",
    "MAX_WORKSPACE_BYTES": "app.services.workspace",
    "MAX_WORKSPACE_FILES": "app.services.workspace",
    "retrieve_repository_snapshot": "app.services.snapshot",
    "SnapshotRetrievalError": "app.services.snapshot",
    "execute_scan_pipeline": "app.services.scan_service",
    "recover_abandoned_scans": "app.services.scan_service",
    "persist_scan_findings": "app.services.finding_service",
    "FindingPersistenceError": "app.services.finding_service",
    "scan_queue": "app.services.scan_queue",
    "ScanQueueError": "app.services.scan_queue",
    "ScanQueueFullError": "app.services.scan_queue",
    "DuplicateScanError": "app.services.scan_queue",
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        module = importlib.import_module(_LAZY_EXPORTS[name])
        val = getattr(module, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")

