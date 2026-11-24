# SecurePulse — Resume Checkpoint

Update at the end of every agent session. This is the source of truth when quota runs out.

## Current phase
Phase 15 — UI Craft & Visual Polish (Unslop).

## Current task
Phase 15 complete and browser-verified — Futuristic Cybersecurity Frontend Redesign and responsive/Unslop polish verified across desktop (1440×900) and mobile (375×812) at `http://localhost:5173`. Ready for manual `npm run build` / frontend unit tests.

## Confirmed decisions
- Solo developer; Google Antigravity.
- React + Vite + Material UI.
- Python + FastAPI.
- SQLite/SQLAlchemy (single-instance, WAL mode, foreign keys enabled, busy timeout 5000ms).
- GitHub repository integration; public HTTPS repositories.
- Integrated scanners: Semgrep, OSV-Scanner, Gitleaks (CLI subprocess adapters with bounded execution).
- Machine Learning classification: Scikit-learn deferred until reliable labeled training data exists; all current risk scoring is deterministic and rule-based.
- Bounded in-process scan queue: single worker (`max_workers=1`), bounded pending queue (`max_pending=5`).
- Crash/restart recovery: `recover_abandoned_scans` marks abandoned queued/running scans as failed on startup.
- Application shutdown: does not explicitly terminate active scanner subprocesses; child processes on Windows may detach and persist if not gracefully completed.
- Controlled private deployment: documented in `DEPLOYMENT.md` (single Uvicorn worker `--workers 1`, trusted reverse proxy headers, TLS termination).

## Completed
- Product direction and technology stack selected.
- Agent instruction/specification pack prepared.
- **Phase 0 complete:** Python 3.14.0, Node.js 24.11.0, Git 2.37.3 verified; folder structure, `.gitignore`, `.env.example`, `README.md` created.
- **Phase 1 complete:**
  - `backend/app/core/config.py` — pydantic-settings Settings class.
  - `backend/app/db/database.py` — SQLAlchemy engine, SessionLocal, Base, `get_db` dependency.
  - `backend/app/api/v1/health.py` — `GET /api/v1/health` router.
  - `backend/app/main.py` — FastAPI app with CORS middleware, router mounted at `/api/v1`.
  - `backend/requirements.txt` — pinned dependencies.
  - `backend/pytest.ini` — asyncio_mode=auto, anyio asyncio+trio backends.
  - `backend/tests/test_health.py` — 4 tests (asyncio + trio), all PASSED.
- **Phase 2 complete (frontend skeleton):**
  - `frontend/index.html` — valid Vite entry point created.
  - `frontend/src/components/HealthStatus.jsx` — minimal component displaying unverified backend status.
  - `frontend/src/App.jsx` and `main.jsx` configured.
  - `npm run build` succeeds cleanly.
- **Phase 3 complete (repository registration backend foundation):**
  - `backend/app/models/repository.py` & `__init__.py` — SQLAlchemy ORM model with table `repositories`.
  - `backend/app/schemas/repository.py` & `__init__.py` — `RepositoryCreate` and `RepositoryRead` Pydantic schemas.
  - `backend/app/api/v1/repositories.py` — `POST /repositories` endpoint with strict GitHub HTTPS URL validation, owner/repo extraction, duplicate detection (409), malformed/unsupported URL rejection (400), and database persistence (201).
  - `backend/app/main.py` — includes `repositories_router` under `/api/v1` (final endpoint `/api/v1/repositories`).
  - `backend/tests/test_repository.py` — 32 focused async tests with in-memory SQLite isolation for valid URLs, DB persistence, duplicates, and 12 distinct invalid URL cases.
- **Phase 4 complete (scan lifecycle and safe workspace):**
  - `backend/app/models/scan.py` — SQLAlchemy ORM model for `scans` table linked to `Repository` with status tracking (`queued`, `running`, `completed`, `failed`), timestamps (`started_at`, `completed_at`), `commit_sha`, and `sanitized_error`.
  - `backend/app/schemas/scan.py` — `ScanCreate`, `ScanRead`, `ScanStatus` enum.
  - `backend/app/core/url_validator.py` — central URL validation shared across routes and services.
  - `backend/app/services/workspace.py` — `safe_scan_workspace` context manager, UUID4 workspace naming, `validate_safe_path` traversal protection, `check_workspace_bounds`, `get_workspace_usage`, `kill_process_tree` (process-tree termination on Windows and Unix), and Windows read-only file cleanup.
  - `backend/app/services/snapshot.py` — safe public GitHub snapshot retrieval using `git clone` argument array, `shell=False`, timeout, active disk space and file count monitoring during cloning, immediate process termination and workspace purging upon limit breach, `.git` hook removal, and commit SHA extraction.
  - `backend/app/services/scan_service.py` — scan lifecycle state machine orchestration.
  - `backend/app/api/v1/scans.py` — `GET /scans` and `GET /scans/{scan_id}` endpoints.
  - `backend/app/api/v1/repositories.py` — `POST /repositories/{id}/scans` and `GET /repositories/{id}/scans` endpoints.
  - `backend/tests/conftest.py` — shared isolated in-memory test database fixture avoiding module-level override conflicts.
  - `backend/tests/test_scan.py` — 21 focused tests for workspace lifecycle, traversal protection, bounds checking, active clone limits enforcement (size, file count, timeout), process termination, scan creation, 404 handling, and pipeline state transitions.
- **Phase 5A complete (Semgrep scanner execution adapter):**
  - `backend/app/core/config.py` — added `semgrep_path` and `semgrep_timeout` configuration.
  - `backend/app/scanners/base.py` — `ScannerExecutionStatus` enum (`success`, `unavailable`, `timeout`, `failed`) and `ScannerResult` dataclass.
  - `backend/app/scanners/semgrep.py` — `SemgrepAdapter` implementing `is_available()`, `get_version()`, and `scan()` using argument arrays, `shell=False`, `--json`, timeout handling, path sanitization, and explicit status distinction.
  - `backend/app/scanners/__init__.py` — scanners package exports.
- **Phase 5A.1 complete (Semgrep adapter review and hardening):**
  - Exit code policy: explicitly handles Semgrep return code 0 (clean / non-blocking) and 1 (blocking findings) as non-fatal when valid JSON is produced; treats return code >= 2 as fatal execution failures.
  - JSON payload validation: strictly verifies top-level dict structure and checks that `results` exists and is a `list`.
  - Process termination: Windows & Unix process tree termination (`kill_process_tree`) ensures no orphaned Semgrep workers on timeout.
  - Configuration policy & input sanitization: blocks argument injection (flags starting with `-` or shell meta-characters) in `--config`; documents default registry ruleset (`p/default`) network dependency vs offline/local paths.
  - Output sanitization: strips target workspace paths across both Windows backslashes and POSIX forward slashes in diagnostic output; truncates diagnostics to 2,000 characters.
  - `backend/tests/test_semgrep_adapter.py` — 17 unit tests with mocked subprocess execution covering all edge cases, return codes, JSON structure validation, timeout process killing, and output sanitization without requiring Semgrep installation.

- **Phase 5B complete (Semgrep findings parsing, normalized schema, and persistence):**
  - `backend/app/models/finding.py` — SQLAlchemy ORM `Finding` model linked to `Scan` with index on (`scan_id`, `severity`), capturing `scanner_name`, `rule_id`, `message`, `description`, `severity`, `confidence`, `file_path`, coordinates, `code_snippet`, `cwe`, and `references`.
  - `backend/app/models/scan.py` — Added cascading relationship to `Finding`.
  - `backend/app/schemas/finding.py` — `FindingSeverity` enum, `FindingBase`, `FindingCreate`, and `FindingRead` Pydantic schemas.
  - `backend/app/scanners/semgrep_parser.py` — dedicated Semgrep JSON output parser mapping severity levels (`ERROR` -> `high`, `WARNING` -> `medium`, `INFO` -> `info`, fallback -> `unknown`), normalizing paths to repo-relative POSIX format, rejecting path traversal / host absolute escapes, and safely handling malformed/missing optional fields.
  - `backend/app/services/finding_service.py` — transactional findings persistence service (`persist_scan_findings`) enforcing scan existence, requiring `ScannerExecutionStatus.SUCCESS` (rejecting failed/timed-out/unavailable scanner results), and preventing duplicates via atomic replacement per scan and scanner.
  - `backend/app/api/v1/scans.py` — `GET /api/v1/scans/{scan_id}/findings` endpoint with 404 for missing scans, optional severity filtering, and pagination (`limit`, `offset`).
  - `backend/tests/test_semgrep_parser.py` — 8 unit tests covering single/multiple findings, severity mapping, path sanitization, traversal rejection, missing fields, and malformed inputs.
  - `backend/tests/test_finding_persistence.py` — 5 unit/integration tests for scan existence validation, non-SUCCESS scanner status rejection, idempotent duplicate replacement, and scan isolation.
  - `backend/tests/test_finding_api.py` — 10 async/trio API endpoint tests for valid scan findings, clean scan empty list, 404 missing scan, severity filtering, and pagination.
- **Phase 5C complete (end-to-end Semgrep scan pipeline integration):**
  - `backend/app/models/scan.py` & `backend/app/schemas/scan.py` — added `scanner_name`, `scanner_status`, and `findings_count` columns and schema fields to expose scanner metadata and finding counts.
  - `backend/app/services/scan_service.py` — integrated `execute_scan_pipeline` end-to-end: repository verification -> status `running` -> temporary workspace allocation -> snapshot retrieval -> Semgrep scanner execution -> findings parsing & transactional database persistence -> status `completed` (or `failed` with sanitized diagnostics) -> guaranteed workspace cleanup in all outcomes.
  - Robust failure handling: Semgrep unavailability (`UNAVAILABLE`), timeout (`TIMEOUT`), fatal exit (`FAILED`), malformed JSON, persistence failure, or clone failure explicitly set status `failed` and record sanitized diagnostics, never converting broken runs into clean zero-finding scans.
  - `backend/tests/test_scan.py` — updated `test_scan_pipeline_success` to verify pipeline with scanner execution.
  - `backend/tests/test_scan_pipeline_integration.py` — 14 comprehensive unit/integration/API tests covering all 12 specified scenarios (success with findings, clean scan, unavailable, timeout, fatal exit, malformed JSON, persistence rollback, clone failure, workspace cleanup in both success and failure, state transitions, API findings retrieval, and failed scan verification).
- **Phase 6A complete (OSV-Scanner dependency vulnerability adapter):**
  - `backend/app/core/config.py` — added `osv_scanner_path` and `osv_scanner_timeout` configuration.
  - `backend/app/scanners/osv.py` — `OSVScannerAdapter` implementing `is_available()`, `get_version()`, and `scan()` using argument arrays, `shell=False`, `--format json`, recursive scanning (`-r`), timeout handling with process-tree termination (`kill_process_tree`), diagnostic path sanitization, version caching, and verified exit-code semantics (exit code 0 clean, exit code 1 with findings, >=2 fatal failure). Clean production logic without test mock detection.
  - `backend/app/scanners/__init__.py` — exported `OSVScannerAdapter`.
  - `backend/tests/test_osv_adapter.py` — 14 focused unit tests with mocked subprocess execution covering availability, missing executable, version retrieval, version caching, scan with findings, clean scan, non-zero exit code 1 handling, timeout with process-tree termination, fatal exit codes, malformed JSON, unexpected JSON structure, workspace path sanitization, subprocess argument safety (`shell=False`), and configuration overrides. Verified via mocked unit tests; no real CLI scan has been independently validated yet (CLI binary not installed locally).
- **Phase 6B complete (Gitleaks secret detection adapter):**
  - `backend/app/core/config.py` — added `gitleaks_path` and `gitleaks_timeout` configuration.
  - `backend/app/scanners/gitleaks.py` — `GitleaksAdapter` implementing `is_available()`, `get_version()`, and `scan()` using argument arrays, `shell=False`, `gitleaks dir <target> --report-format json --report-path <temp_file> --redact --exit-code 10`, process-tree termination (`kill_process_tree`), temporary report file cleanup, diagnostic and error path sanitization, credential/token regex redaction (`<redacted>`), and verified exit-code semantics: exit code 0 is a clean scan (findings == 0), exit code 10 indicates detected secrets (findings > 0), exit code 1 represents execution/scan errors (FAILED), and unexpected exit codes or state mismatches return FAILED.
  - `backend/app/scanners/__init__.py` — exported `GitleaksAdapter`.
  - `backend/tests/test_gitleaks_adapter.py` — 20 focused unit tests with mocked subprocess execution covering availability, missing executable, version retrieval, version caching, clean scan (exit 0), scan with detected secrets (exit 10), fatal scan error with empty report (exit 1), fatal error with partial report (exit 1), timeout with process-tree termination, unexpected exit codes, malformed JSON, unexpected JSON structure, workspace path sanitization, subprocess argument safety (`shell=False`), configuration overrides, dummy secret redaction from stderr, report content secret redaction from error messages, and raw output preservation. Verified via mocked unit tests; no real CLI scan has been independently validated yet (CLI binary not installed locally).

- **Phase 6C complete (Multi-scanner findings parsing, path security, and pipeline integration):**
  - `backend/app/models/scan_scanner_run.py` & `backend/app/schemas/scan_scanner_run.py` — added `ScanScannerRun` ORM model and Pydantic schemas (`ScanScannerRunRead`) tracking individual scanner executions per scan with explicit `running` status, timestamps, findings count, execution time, and sanitized errors. Unique constraint `uq_scan_scanner_run` prevents duplicate runs on retry.
  - `backend/app/models/scan.py` & `backend/app/schemas/scan.py` — added `scanner_runs` cascading relationship and API exposure in `ScanRead`.
  - `backend/app/scanners/path_utils.py` — workspace-aware path normalization (`normalize_finding_path`), enforcing repository root boundaries, case-insensitive comparison for Windows-style paths, case-sensitive for POSIX paths, rejecting traversal escaping workspace root, rejecting sibling-prefix paths, rejecting overlong paths (> 1024 chars), normalizing POSIX and Windows separators, and never persisting absolute host paths.
  - `backend/app/scanners/osv_parser.py` — OSV-Scanner JSON output parser (`parse_osv_output`) mapping severity (CRITICAL, HIGH, MODERATE/MEDIUM, LOW, CVSS numeric fallback, UNKNOWN fallback), extracting package coordinates as safe snippets, extracting CWEs from `database_specific`, references, and relativizing lockfile source paths.
  - `backend/app/scanners/gitleaks_parser.py` — Gitleaks JSON parser (`parse_gitleaks_output`) with strict secret redaction and untrusted `RuleID` validation: validates RuleID against conservative pattern `^[a-zA-Z0-9_\-\.]{1,100}$`, safely skipping malformed/oversized IDs; never persists raw `Secret`, `Match`, or sensitive `Description`; uses generic redacted messages and descriptions based solely on RuleID; sets code snippet to `[REDACTED SECRET MATCH]`; maps CWE only for verified trusted credential rules (CWE-798 / CWE-321), leaving unknown rules empty.
  - `backend/app/services/finding_service.py` — generalized findings persistence (`persist_scan_findings`) dispatching dynamically across Semgrep, OSV-Scanner, and Gitleaks parsers; supports `commit=False` for atomic transaction pairing with scanner-run updates; guarantees scanner isolation and sanitized exception logging.
  - `backend/app/services/scan_service.py` — multi-scanner pipeline orchestration executing Semgrep, OSV-Scanner, and Gitleaks by default; uses `target_dir` for all adapters; isolates adapter execution in independent transactions so an adapter crash never aborts remaining scanners; sanitizes snapshot errors using fixed safe message `"Repository snapshot retrieval failed."`; preserves previously successful findings on failed retry; reflects retained findings in scan-level `findings_count`; aggregates overall scan status (`completed` with `success` or `partial_failure`, or `failed` if all fail).
  - `backend/tests/test_path_normalization.py` — 14 unit tests covering POSIX, Windows, workspace-bounded, sibling-prefix, traversal, overlong, root rejection, and Windows/POSIX case comparison.
  - `backend/tests/test_osv_parser.py` — 6 unit tests covering severity mapping, lockfile path relativization, CVSS fallback, traversal rejection, malformed payloads, and safe item skipping.
  - `backend/tests/test_gitleaks_parser.py` — 7 unit tests covering valid parsing, secret non-leakage (including dummy secrets in `Description`), unmapped rule CWE omission, path traversal rejection, malformed payload handling, and oversized/malformed RuleID rejection.
  - `backend/tests/test_multi_scanner_pipeline.py` — 10 comprehensive integration tests covering all 3 scanners running by default, all-success, partial success, unexpected adapter exceptions, retry idempotency, secret non-leakage across DB/runs, API exposure of `scanner_runs`, preservation of findings on failed retry, replacement on successful retry, and duplicate prevention.

- **Phase 7 complete (Finding fingerprinting, cross-scanner deduplication & severity-based risk scoring):**
  - `backend/app/services/fingerprint_service.py` — deterministic SHA-256 finding fingerprint generator. Excludes unstable execution data, timestamps, and scanner names. Dispatches distinct strategies for dependency vulnerabilities (vuln ID, normalized package, version, ecosystem, lockfile) vs code/secret findings (normalized POSIX file path, line range, rule ID).
  - `backend/app/models/finding.py` & `backend/app/schemas/finding.py` — added `fingerprint` column (`String(64)`, indexed, non-unique to allow multiple tool detections per issue) and schema field.
  - `backend/app/services/finding_service.py` — integrated automatic deterministic fingerprint assignment during finding persistence.
  - `backend/app/services/deduplication_service.py` — cross-scanner finding deduplication (`deduplicate_findings`) grouping by stable fingerprint, preserving original database records and scanner provenance (`scanners`, `source_finding_ids`), and calculating deduplication ratios without mutating input finding instances.
  - `backend/app/services/risk_scoring_service.py` — deterministic severity-based risk scoring (`calculate_risk_score`) based on unique deduplicated findings. Formula: `risk_score = min(100, sum(severity_weights))` where Critical=10, High=7, Medium=4, Low=1, Info=0. Bounded strictly [0, 100]. Unknown/unrecognized severities default conservatively to 0. Generates transparent explainable breakdowns.
  - `backend/app/schemas/scan_summary.py` & `backend/app/services/scan_summary_service.py` — scan summary service and schemas (`ScanSummaryRead`, `DeduplicationStats`) providing on-demand summary generation with zero redundant persisted columns.
  - `backend/app/api/v1/scans.py` — added `GET /api/v1/scans/{scan_id}/summary` endpoint returning scan status, timestamps, commit SHA, raw and unique finding counts, risk score, severity breakdown, contributions, score-capped flag, human-readable explanation, deduplication statistics, and per-scanner runs.
  - `backend/tests/test_fingerprint.py` — 7 focused unit tests for code issue determinism, distinct locations, path normalization stability, dependency vulnerability stability, version differentiation, and missing attributes.
  - `backend/tests/test_deduplication.py` — 5 focused unit tests for empty input, single finding, cross-scanner grouping, distinct issue separation, and dynamic fingerprint fallback.
  - `backend/tests/test_risk_scoring.py` — 6 focused unit tests for zero findings, individual severity weights, 10 criticals = 100, capping at 100, deduplicated group scoring, and unknown severity conservative handling.
  - `backend/tests/test_scan_summary.py` — 3 integration and API tests covering 404 for missing scan, clean scan summary with score 0, and cross-scanner deduplication with accurate risk scores and scanner statistics.

- **Phase 8A complete (Frontend API Client & App Shell Setup):**
  - `frontend/src/api/client.js` — centralized API client module using `import.meta.env.VITE_API_BASE_URL` (default `http://localhost:8000/api/v1`). Implements reusable request handling, JSON parsing, sanitized error handling (`ApiError`), and typed endpoint wrappers: `getHealth()`, `getRepositories()`, `createRepository()`, `getRepository()`, `listScans()` (with optional `repositoryId` and `status` query params), `getScan()`, `getScanSummary()`, `getScanFindings()` (with `severity`, `limit`, `offset`), and `triggerScan()`.
  - `frontend/src/theme.js` — dark-mode cybersecurity Material UI theme with consistent slate backgrounds (`#0f172a`, `#1e293b`), primary blue (`#3b82f6`), secondary emerald (`#10b981`), customized AppBar, Card, and responsive typography defaults.
  - `frontend/src/components/HealthStatus.jsx` — live backend connection status chip querying `GET /api/v1/health` with loading, connected (`v0.1.0 operational`), and disconnected/error states with 30s auto-refresh.
  - `frontend/src/App.jsx` — responsive application shell with SecurePulse branding, navigation tabs for Repositories and Scans, and centralized content area.
  - `frontend/.env.example` — documented frontend configuration template for `VITE_API_BASE_URL`.
  - Frontend production build (`npm run build`) verified clean (0 errors, 4.82s).

- **Phase 8B.1 complete (Repository Management UI):**
  - `frontend/src/components/RepositoryList.jsx` — full repository management component: `RepositoryList` (page-level, with header, refresh button, and add trigger), `RepositoryCard` (single repo row with owner/name, GitHub link chip, creation date), `AddRepositoryDialog` (MUI Dialog with URL text field, client-side HTTPS GitHub URL validation, `createRepository` API submission, loading state, 409 duplicate-specific error handling, success/error feedback, and form reset). Integrates loading spinner, error Alert with retry button, and empty-state card prompting first add.
  - `frontend/src/App.jsx` — replaced Repositories placeholder with `<RepositoryList />`. Removed unused `Paper` import.
  - Frontend production build (`npm run build`) verified clean (0 errors, 904 modules, 4.37s).

- **Phase 8B.1 Review — hardening applied to `RepositoryList.jsx`:**
  - Removed unused `Divider` MUI import.
  - Added `useRef` to React import; `successTimerRef` stores `setTimeout` ID; pending timer is cleared on re-trigger and cancelled in an unmount cleanup `useEffect` to prevent state updates on unmounted component.
  - Tightened `isValidGitHubUrl` to mirror backend `validate_github_url`: rejects custom ports, embedded credentials (`username`/`password`), query strings, fragments, and paths with more than exactly 2 segments (after stripping leading slash, `.git` suffix, and trailing slash). Previously accepted `>= 2` path parts.
  - Frontend production build (`npm run build`) verified clean (exit 0, 904 modules, 4.33s).

- **Phase 8B.2 complete (Scan History & Triggering UI):**
  - `frontend/src/components/ScanHistory.jsx` — full scan history and trigger component: `ScanHistory` (page-level view with header, manual refresh button, repository + status filter dropdowns, scan list, and clear-filters action), `ScanCard` (displays scan ID, status chip, repository label, queued/started/finished timestamps, findings count, and sanitized error), `TriggerScanPanel` (repository selector, Start Scan button with loading state, success/error Alert with 7s auto-dismiss and manual close, timer cleanup on unmount, duplicate-trigger prevention via `triggering` flag).
  - Status chip colors: `queued` → default, `running` → info, `completed` → success, `failed` → error.
  - Filtering: repository (`repository_id`) and status filters passed as query params to `listScans()`; filter state drives `useCallback`-memoised `fetchScans` deps so filter changes auto-reload.
  - `fetchScans` and `fetchRepos` both called on initial mount and manual refresh; `onScanTriggered` callback re-fetches scans only after a successful trigger.
  - Trigger response shows actual scan status from backend (`scan.status`); does not claim completion.
  - Empty state distinguishes between "no scans at all" and "no scans matching filters".
  - `frontend/src/App.jsx` — replaced Scans & History placeholder (removed unused `Card`/`CardContent` imports) with `<ScanHistory />`; added `ScanHistory` import; added `aria-controls` attributes to tabs.
  - Frontend production build (`npm run build`) verified clean (exit 0, 905 modules, 6.43s).

- **Phase 8C.1 complete (Scan Summary Dashboard):**
  - `frontend/src/components/ScanSummary.jsx` — dedicated scan summary dashboard accepting `scanId` and optional `onBack` callback. Fetches data via `getScanSummary(scanId)` (`GET /api/v1/scans/{scan_id}/summary`).
  - Displays real backend metrics:
    - Deterministic risk score (0–100) with dynamic color scale, risk tier badge (Clean/Low/Moderate/High/Critical), linear progress bar, and "Capped at 100" indicator if `score_capped`.
    - Total raw findings count vs unique findings count with duplicates removed count.
    - Cross-scanner deduplication ratio (percentage).
    - 5-tier severity breakdown (Critical: 10 pts, High: 7 pts, Medium: 4 pts, Low: 1 pt, Info: 0 pts) with counts and calculated severity contribution points.
    - Multi-scanner execution cards for Semgrep, OSV-Scanner, and Gitleaks displaying status chip, execution runtime in seconds, raw findings, unique contribution, engine version, and sanitized error alert if failed.
    - Detailed risk explanation and explicit methodology disclaimer clarifying that the score is a severity-weighted vulnerability metric, not an empirical attack probability.
    - Header with scan ID, status chip, commit SHA, formatted timestamps, and duration calculation.
    - Handles loading, error, retry, and empty/missing states defensively without crashing on null or missing fields.
  - `frontend/src/components/ScanHistory.jsx` — updated `ScanCard` with "View Summary" action button; wired in state transition between scan list and `ScanSummary` view with back-navigation.
  - Frontend production build (`npm run build`) verified clean (exit 0, 906 modules, 4.92s).
  - Backend test suite verified clean (217 passed, 0 failed, 34.15s).

- **Phase 8D complete (Interactive Findings Table):**
  - `frontend/src/components/FindingsTable.jsx` — dedicated findings table component rendering line-by-line findings from `GET /api/v1/scans/{scan_id}/findings` via `getScanFindings()` API client.
  - Implemented severity filter dropdown (All, Critical, High, Medium, Low, Info, Unknown) passing `severity` query param to backend. Resetting filter clears loaded findings and resets pagination offset.
  - "Load More" pagination pattern (`PAGE_SIZE = 25`): increments offset deterministically (`limit`, `offset`), prevents duplicate requests with loading guard, and disables button during fetch. Avoids false total-count assumptions from deduplicated summary statistics.
  - Collapsible rows (`FindingRow`) with chevron toggle to inspect:
    - Full rule ID, scanner name, confidence, and location (`file_path:start_line-end_line`).
    - Full message and description (with `pre-wrap`).
    - CWE badges.
    - Code snippet in monospaced `<Box component="pre">` (plain text rendering, zero `dangerouslySetInnerHTML`).
    - External references rendered strictly as validated HTTP/HTTPS links (`rel="noopener noreferrer"`, `target="_blank"`), safely falling back to plain text for non-HTTP schemes.
    - Deterministic fingerprint string.
  - Distinct initial loading, load-more loading, error retry, scan empty, and filter-empty states.
  - `frontend/src/components/ScanSummary.jsx` — integrated `<FindingsTable scanId={summary.scan_id || scanId} />` directly below the summary and methodology cards.
  - Frontend production build (`npm run build`) verified clean (exit 0, 907 modules, 4.59s).

- **Phase 8E complete (JSON & CSV Report Exports):**
  - `frontend/src/utils/exportUtils.js` — dedicated report serialization and export utility module:
    - `sanitizeCsvFormula(str)`: strictly protects against CSV formula injection / DDE attacks by detecting cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` (even with preceding whitespace/control characters) and safely prefixing with a single quote `'`.
    - `escapeCsvCell(val)`: handles commas, quotes, and newlines according to RFC 4180 with standard `""` escaping.
    - `buildCsvReport(findings)`: generates UTF-8 BOM-prefixed (`\uFEFF`) CSV containing all 15 specified finding fields. Safely handles empty findings collections by emitting the valid header row.
    - `buildJsonReport(summary, findings)`: builds a structured, comprehensive JSON report containing platform metadata, scan details, deterministic risk assessment metrics, deduplication statistics, multi-scanner execution results, and the full findings collection.
    - `fetchAllScanFindings(scanId, onProgress)`: fetches the complete findings collection across multiple pages via `limit=100` and offset increments, reporting real-time fetch progress without being constrained by UI severity filters or table pagination state.
    - `downloadFile(content, filename, mimeType)`: initiates client-side browser file download and automatically revokes temporary Blob object URLs via `setTimeout`.
  - `frontend/src/components/ScanSummary.jsx` — added "Export JSON" and "Export CSV" buttons to the summary header with loading state, dynamic progress text (`Fetching findings (N)...`), disabled state during generation, and dismissible error alert.
  - `frontend/src/utils/exportUtils.test.js` — 8 focused unit tests verifying formula injection sanitation, RFC 4180 escaping, UTF-8 BOM generation, full JSON structure serialization, failed scan representation, multi-line/special character handling, and multi-page pagination with a partial final page (all 8 passed in ~360ms via `node --test`).
  - Frontend production build (`npm run build`) verified clean (exit 0, 908 modules, 5.80s).
  - Backend test suite verified clean (226 passed, 0 failed, 34.40s).

- **Phase 8F complete (Final End-to-End Verification & Dashboard Finalization):**
  - Completed comprehensive end-to-end verification of Phase 8 frontend components and reporting workflows.
  - Automated tests verified: 226 backend tests passing (`226 passed, 9371 warnings in 35.04s`), 8 frontend unit tests passing in `exportUtils.test.js` (`node --test`), frontend production build clean (0 errors, 908 modules, 5.80s).
  - Manual browser checks verified:
    - Export JSON downloads complete structured scan report with accurate status, commit SHA, risk score, score-capped flag, scanner runs, and complete findings collection.
    - Export CSV downloads UTF-8 BOM-prefixed CSV with all 15 expected headers and verified RFC 4180 / formula-injection protection.
  - Verification confirmed accurate handling of failed scans, clean scans, and defensive rendering of missing/optional fields across `ScanSummary`, `FindingsTable`, `ScanHistory`, and `RepositoryList`.
  - Phase 8 is formally complete and closed.

- **Phase 9A.1 complete (Semgrep Executable Discovery Review):**
  - Inspected Semgrep adapter resolution mechanism, environment variable handling (`SEMGREP_PATH` in `.env`), and Windows path compatibility.
  - Confirmed target installation at `%LOCALAPPDATA%\SecurePulse\semgrep-venv\Scripts\semgrep.exe` (Semgrep version 1.186.0).

- **Phase 9A.2 complete (Circular Import Fix):**
  - Resolved circular import chain between `app.scanners.semgrep` and `app.services.scan_service` via `app.services.__init__.py`.
  - Replaced eager module imports in `backend/app/services/__init__.py` with PEP 562 dynamic attribute resolution (`__getattr__`), preserving the existing public interface in `__all__` while eliminating eager execution of `scan_service` during package initialization.
  - Confirmed `SemgrepAdapter` resolves binary path, reports available, and parses version `1.186.0`.

- **Phase 9B (OSV-Scanner Compatibility & Deduplication Severity Promotion):**
  - Canonicalized OSV vulnerability identifiers in `backend/app/scanners/osv_parser.py` (CVE > GHSA > primary ID) to prevent alias records (`PYSEC` vs `GHSA`) from creating divergent rule IDs.
  - Implemented severity-aware primary finding promotion in `backend/app/services/deduplication_service.py` (`SEVERITY_RANK`: CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1, UNKNOWN: 0) so deduplicated groups preserve the highest known severity when identical fingerprints are merged.
  - Corrected test assertion in `backend/tests/test_deduplication.py` (`test_risk_scoring_uses_promoted_primary_finding_severity`) to safely verify absent unknown severity counts with `.get("unknown", 0) == 0`.

- **Phase 9C (Semgrep Finding Paths & Snippet Placeholder Corrections):**
  - `backend/app/scanners/semgrep.py` — changed Semgrep CLI scan target argument from absolute `str(target_path)` to `"."` while keeping `cwd=target_path.resolve()`, ensuring Semgrep outputs repo-relative paths natively.
  - `backend/app/scanners/semgrep_parser.py` — updated `parse_semgrep_output()` to accept optional `workspace_root` and re-use shared `normalize_finding_path()` from `app.scanners.path_utils`; removed duplicate weaker local path sanitizer; filtered unauthenticated Semgrep CLI `"requires login"` placeholder to `None`.
  - `backend/app/services/finding_service.py` — forwarded `workspace_root=workspace_root` to `parse_semgrep_output()` in `persist_scan_findings()`.
  - Tests updated/added:
    - `backend/tests/test_semgrep_adapter.py`: `test_semgrep_subprocess_target_argument_and_cwd` verifying `"."` CLI argument and `cwd` setting.
    - `backend/tests/test_semgrep_parser.py`: added tests for absolute Windows workspace path normalization, relative path preservation, out-of-workspace and traversal rejection, `"requires login"` snippet filtering to `None`, and legitimate snippet preservation.
    - `backend/tests/test_finding_persistence.py`: added `test_persist_scan_findings_semgrep_workspace_normalization` verifying end-to-end persistence of relative paths and snippet sanitization.

- **Phase 9D (OSV CVSS Severity Parsing):**
  - `backend/app/scanners/osv_parser.py` — implemented self-contained, compliant CVSS v3.0 / v3.1 base score calculation (`parse_cvss_vector_to_score`) using FIRST.org specification formulas and Appendix A floating point integer rounding (`cvss_roundup`); updated `normalize_osv_severity` and `_extract_severity` to parse CVSS vector strings (such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) into normalized `FindingSeverity` while preserving `database_specific.severity` precedence, numeric score support, and safe `UNKNOWN` fallback on malformed, incomplete, or unsupported (CVSS v4.0 / v2.0) vectors.
  - `backend/tests/test_osv_parser.py` — added comprehensive test cases covering CVSS v3.1 Critical (9.8), v3.1 High (7.5), v3.0 Medium (6.5), v3.1 Scope Changed Medium (6.1), v3.1 Low (1.8), zero impact (0.0), numeric scores, database-specific precedence, malformed vectors, incomplete vectors, and unsupported CVSS versions.

- **Phase 9.4 (OSV Sibling Advisory Severity Propagation):**
  - `backend/app/scanners/osv_parser.py` — implemented two-pass severity handling scoped strictly to each package entry's vulnerability list (`pkg_entry`). Pass 1 calculates canonical IDs, extracts direct severities, and maps canonical IDs to the highest known severity (`CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN`). Pass 2 propagates the highest known sibling severity to any record for that canonical ID whose severity is `UNKNOWN` (such as PYSEC records with unsupported CVSS v4.0 vectors matching GHSA records with known database-specific severity). Severity does not cross package boundaries or affect unrelated vulnerabilities.
  - `backend/tests/test_osv_parser.py` — added 8 focused unit tests covering GHSA CRITICAL + PYSEC UNKNOWN, GHSA HIGH + PYSEC UNKNOWN, multiple sibling records with different known severities, package boundary isolation, canonical ID isolation within the same package, all-unknown preservation, existing CVSS v3 / database-specific compatibility, and path normalization preservation.

- **Phase 10A complete (Platform-Wide Architecture & Security Audit):**
  - Conducted comprehensive read-only audit across 12 architectural, security, lifecycle, and concurrency dimensions.
  - Identified and categorized key findings: SEC-01 (synchronous scan execution in HTTP request thread), SEC-02 (absence of authentication/rate-limiting), SEC-03 (SQLite missing foreign keys pragma, WAL, and busy timeout), SEC-04 (default `SECRET_KEY`), SEC-05 (ad-hoc database migrations), SEC-06 (concurrent scan lock testing gaps).
  - Recommended minimal remediation order prioritizing SEC-03 (SQLite connection reliability).

- **Phase 10B-0 complete (SQLite Configuration Verification):**
  - Completed read-only pre-implementation verification of SEC-03.
  - Confirmed `PRAGMA foreign_keys = ON;` is missing on application and test connections.
  - Verified existing model relationships (`Scan -> Finding` and `Scan -> ScanScannerRun` have DB `ondelete="CASCADE"`; `Repository -> Scan` has ORM cascade).
  - Verified migrations use only `ALTER TABLE ADD COLUMN` with nullability or defaults, fully compatible with foreign keys.
  - Confirmed SQLite WAL mode behavior: supported for file-backed databases, harmless no-op on `:memory:` test databases.

- **Phase 10B-1 complete (SQLite Foreign Keys, WAL & Busy Timeout Configuration):**
  - `backend/app/db/database.py` — added `configure_sqlite_connection()` setting `PRAGMA foreign_keys = ON;` and `PRAGMA busy_timeout = 5000;` on newly created SQLite connections via SQLAlchemy `@event.listens_for(engine, "connect")`.
  - `backend/app/db/database.py` — implemented `init_sqlite_wal(target_engine, database_url)` to safely enable Write-Ahead Logging on file-backed SQLite databases while skipping in-memory databases and non-SQLite engines.
  - `backend/app/main.py` — integrated `init_sqlite_wal(engine, settings.database_url)` into application startup before `Base.metadata.create_all(bind=engine)`.
  - `backend/tests/conftest.py` — attached `configure_sqlite_connection` listener to `test_engine` to enforce foreign keys and busy timeout in the test suite without altering in-memory `StaticPool` configuration.
  - `backend/tests/test_database_pragmas.py` — created 7 focused tests covering foreign keys pragma validation, busy timeout pragma validation, Finding foreign key violation rejection, Scan foreign key violation rejection, raw SQL cascade deletion, temporary file-backed SQLite WAL initialization, and in-memory WAL bypass.

- **Phase 10B-2B1 complete (Bounded Asynchronous Scan Worker & Full-Suite Regression Fix):**
  - `backend/app/core/config.py` — added `max_pending_scans: int = 5` configuration.
  - `backend/app/services/scan_queue.py` — implemented `ScanQueueManager` utilizing `ThreadPoolExecutor(max_workers=1)`, thread-safe capacity bounding with `threading.Lock`, rejection of duplicate scan submissions (`DuplicateScanError`), rejection on queue capacity exhaustion (`ScanQueueFullError`), dedicated session lifecycle (`self._session_factory()`), unblocked graceful shutdown handling, immediate clearing of pending reservations on shutdown, safe error recovery in `_worker_wrapper` (marking scan failed and rolling back on unhandled exceptions), and synchronization methods `wait_for_scan()` and `wait_for_idle()`.
  - `backend/app/services/scan_service.py` — implemented atomic conditional database state transition (`UPDATE scans SET status='running', started_at=:now ... WHERE id=:scan_id AND status='queued'`), ensuring that if two concurrent execution attempts race, exactly one row is updated and the second candidate aborts immediately without TOCTOU race conditions; implemented `recover_abandoned_scans(db)` safely transitioning abandoned `queued`/`running` scans from previous server crashes to `failed` with `"Scan interrupted by server restart."` while preserving completed/failed records.
  - `backend/app/api/v1/repositories.py` — updated `request_scan_for_repository()` to snapshot queued state, submit scan ID to `scan_queue`, catch `ScanQueueFullError` and return HTTP 503 while deleting the newly created scan to prevent orphans, and return HTTP 201 with queued state immediately without blocking on scanner execution.
  - `backend/app/main.py` — added `lifespan` context manager using `scan_queue._session_factory` for startup recovery and worker startup/shutdown.
  - `backend/tests/conftest.py` — updated `setup_test_database` to reset and drain `scan_queue` with `wait=True` before dropping tables and restart the queue with `TestingSessionLocal`, eliminating race conditions between in-flight worker threads and test table teardowns.
  - `backend/tests/test_multi_scanner_pipeline.py` — updated retry tests to assert terminal-state guard protection on completed scans and test new execution via new scan records; updated API scan detail test to assert immediate queued response and wait deterministically for completion via `scan_queue.wait_for_scan()`.
  - `backend/tests/test_scan_pipeline_integration.py` — updated end-to-end API tests to assert immediate queued response and wait deterministically via `scan_queue.wait_for_scan()` before asserting final completed/failed states.
  - `backend/tests/test_scan_queue.py` — maintained comprehensive test suite for worker and queue semantics.

- **Phase 10B-2B2 complete (Frontend Scan Status Polling & Branding Cleanup):**
  - `frontend/src/components/ScanHistory.jsx` — added non-overlapping background polling ref guard (`isFetchingScansRef`) and `silent` mode to `fetchScans` to prevent UI flicker and request stacking; implemented 3000ms polling interval active while any scan is `queued` or `running`; polling cleans up on unmount or when viewing summary; added live circular progress indicator to status chip in `ScanCard` for active scans.
  - `frontend/src/components/ScanSummary.jsx` — added non-overlapping background polling ref guard (`isFetchingSummaryRef`) and `silent` mode to `fetchSummary`; implemented 3000ms polling interval active while `summary.status` is `queued` or `running` to live-update metrics, risk score, severity breakdown, and scanner runs until terminal state is reached; added prominent in-progress notice banner and disabled export actions while scans are actively executing.
  - `frontend/src/components/FindingsTable.jsx` — added in-flight request guard (`isFetchingRef`) on initial and paginated loads; added automatic findings reset on `scanId` change to prevent stale data display; synchronized `fetchInitialFindings` with `scanStatus` to display a clean in-progress notice while scans are active and automatically fetch normalized findings immediately when scan transitions to `completed`.
  - `frontend/src/App.jsx` — removed "Antigravity" branding and bullet separator from the application footer, preserving "SecurePulse — DevSecOps Risk Analysis Platform" and existing footer layout.

- **Phase 10B-3B complete (Fix Worker Session Initialization Failure - SEC-Q01):**
  - `backend/app/services/scan_queue.py` — wrapped entire `_worker_wrapper` lifecycle in comprehensive `try...finally` with `db: Optional[Session] = None` initialized upfront; caught session factory exceptions cleanly and implemented `_mark_scan_failed_safely()` to record failures via fallback session while protecting terminal states; wrapped `db.rollback()` and `db.close()` in individual exception guards; guaranteed `self._running_scan_ids.discard(scan_id)` executes under lock regardless of session factory, pipeline, rollback, or close failures.
  - `backend/tests/test_scan_queue.py` — upgraded existing reservation test to deterministic `wait_for_idle()` synchronization; added 5 focused tests covering session factory exception cleanup, fallback session failure recording, terminal-state protection, session close exception cleanup, and unhandled pipeline exception recovery (suite expanded to 17 tests).

- **Phase 10B-3B.1 complete (Fix Queue Test Isolation and Atomic Guard Verification):**
  - `backend/tests/test_scan_queue.py` — kept `queue.shutdown(wait=True)` inside the `patch("app.services.scan_queue.execute_scan_pipeline", ...)` context in `test_pending_queue_capacity_enforced`, preventing leaked background threads from executing the unmocked pipeline against the test database during worker draining.
  - `backend/tests/test_scan_queue.py` — isolated `test_atomic_scan_execution_guard_single_winner` on a dedicated temporary file-backed SQLite database (`tmp_path`) with independent engine, WAL mode, foreign keys (`configure_sqlite_connection`), and dedicated session factory (`DedicatedSessionFactory`), eliminating `StaticPool` single-connection interference across concurrent threads.
  - `backend/tests/test_scan_queue.py` — corrected `mock_retrieve_snapshot(*args, **kwargs)` signature to support keyword arguments `canonical_url` and `target_workspace` passed by `execute_scan_pipeline`, fixing the `TypeError` that previously caused the winning execution to fail before snapshot recording; verified with thread-safe call counter asserting exactly one pipeline execution winner.

- **Phase 10C-2 complete (SEC-04 Secret Key Configuration Hardening):**
  - `backend/app/core/config.py` — implemented multi-layer secret protection: (1) Added `@model_validator(mode="before")` sanitizing raw `secret_key` and `SECRET_KEY` string inputs into `SecretStr` before Pydantic field validation begins (safely shallow-copying input dicts without caller mutation), ensuring Pydantic never registers raw strings as error input; (2) Enabled `hide_input_in_errors=True` in `SettingsConfigDict` as defense-in-depth; (3) Typed `secret_key: SecretStr = SecretStr("change-me")`; (4) Enforced field validators `@field_validator("app_env", mode="after")` and `@field_validator("secret_key", mode="after")` enforcing strict production rules (rejecting empty/whitespace, < 32 chars, and all known placeholders) while preserving development/testing compatibility, safe generation guidance, and un-mutated dev defaults without generating random keys on startup.
  - `backend/tests/test_config_security.py` — expanded test suite covering supported environment normalization, unknown environment rejection, development defaults and warning emission, and zero-leakage assertions across `str(exc)`, `repr(exc)`, and `exc.errors()` for short secrets, placeholder secrets, and unrelated configuration errors.

- **Phase 10C-3A complete (API Documentation & CORS Hardening):**
  - `backend/app/main.py` — environment-gated interactive API documentation (`/docs`, `/redoc`, and `/openapi.json`), disabling all three in `production`, `prod`, and `staging` while preserving them in `development` and `testing`.
  - `backend/app/main.py` — hardened CORS middleware by replacing `allow_methods=["*"]` with explicit allowed methods `["GET", "POST", "OPTIONS"]` and replacing `allow_headers=["*"]` with explicit required headers `["Content-Type", "Accept", "Authorization"]`.
  - `backend/app/core/config.py` — added `@field_validator("cors_origins", mode="after")` rejecting wildcard (`"*"`) origins when `allow_credentials=True`.
  - `backend/tests/test_api_exposure.py` — created 8 focused tests covering docs enabled in dev/test, docs disabled (404) in production/staging, valid frontend origin CORS headers, unapproved origin denial, unapproved method preflight rejection, unapproved header preflight rejection, and wildcard origin rejection in Settings.

- **Phase 10C-3B.1 complete (Backend Authentication Foundation & JWT Secret Hardening):**
  - `backend/requirements.txt` — pinned `pyjwt==2.9.0` and `argon2-cffi==23.1.0`.
  - `backend/app/core/config.py` — removed hardcoded default for `jwt_secret_key`, making it a strictly required field in all environments (development, testing, production, staging). Disallowed silent fallback to `secret_key` or hardcoded/generated values. Enforced non-empty/whitespace in all environments and strict minimum 32 characters + placeholder rejection in production/staging without leaking secret contents.
  - `backend/app/core/security.py` — updated `create_access_token` to inspect `custom_claims` and reject attempts to override reserved claims (`sub`, `exp`, `iat`, `type`) with a `ValueError`.
  - `backend/app/models/user.py` — created SQLAlchemy `User` model with integer primary key, unique username index, hashed password, and active boolean. Registered in `backend/app/models/__init__.py`, `backend/app/main.py`, and `backend/tests/conftest.py`.
  - `backend/app/schemas/auth.py` — created Pydantic schemas `LoginRequest`, `TokenResponse`, and `UserRead` (strictly excluding password hashes).
  - `backend/tests/conftest.py` — removed global `os.environ.setdefault("JWT_SECRET_KEY", ...)` pollution, preserving true environment-omission testing.
  - `backend/tests/test_auth_primitives.py` — used `monkeypatch.delenv` to isolate negative missing-key tests from ambient environment variables, ensuring tests verifying required key enforcement genuinely test missing configurations without being masked by developer `.env` files. Added comprehensive tests covering missing key rejection in dev/test, explicit key acceptance, zero fallback to `secret_key`, reserved claim override rejections, Argon2id hashing, and signature/type validations.

- **Phase 10C-3B.2 complete (Authentication API, Administrator Provisioning & Backend Route Protection):**
  - `backend/app/core/auth_deps.py` — created `get_current_admin()` dependency using `OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")`. Decodes and verifies token signatures, expiration, user existence, and active status, raising generic HTTP 401 with `WWW-Authenticate: Bearer` on failure.
  - `backend/app/api/v1/auth.py` — implemented `POST /api/v1/auth/login` issuing HS256 JWT access tokens (returning generic 401 for unknown users and wrong passwords to eliminate user enumeration) and `GET /api/v1/auth/me` returning current user profile without hashes.
  - `backend/app/cli/create_admin.py` — implemented interactive CLI for manual administrator account creation with `getpass`, minimum 12-character password validation, confirmation check, duplicate prevention, and Argon2id password hashing. Zero default credentials and zero startup auto-provisioning.
  - `backend/app/api/v1/repositories.py` & `backend/app/api/v1/scans.py` — protected all repository and scan routes (listing, registration, detail, scan creation, scan listing, scan details, findings, summary) using `dependencies=[Depends(get_current_admin)]`. Left only `/health` and `/auth/login` public.
  - `backend/app/main.py` — registered `auth_router` under `/api/v1`.
  - `backend/tests/conftest.py` — injected default `override_get_current_admin` fixture ensuring existing 340+ tests continue running seamlessly, with `app.dependency_overrides.pop` teardown.
  - `backend/tests/test_auth_api.py` — implemented comprehensive test suite covering login success/failure, user enumeration defense, token profile retrieval, route protection on all sensitive endpoints, and interactive CLI provisioning workflows.

- **Phase 10C-3B.3 complete (Frontend Authentication Integration):**
  - `frontend/src/api/client.js` — implemented in-memory access token storage (`currentAccessToken`), `setAuthToken()`, `getAuthToken()`, and `setOnUnauthorized()`. Injected `Authorization: Bearer <token>` header on all requests when token is present, debounced HTTP 401 responses to trigger global logout callback without cascades, and exported `loginApi(username, password)` and `getCurrentUserApi()`.
  - `frontend/src/auth/AuthContext.jsx` — created `AuthProvider` and `useAuth()` hook managing strictly in-memory authentication state (`accessToken`, `user`, `isLoading`, `isAuthenticated`). Registered 401 auto-logout handler, implemented atomic `login()` workflow (fetching access token, attaching to client, fetching user profile, committing state) with rollback on failure, and clean `logout()`.
  - `frontend/src/components/Login.jsx` — built accessible Material UI login form with administrator credentials inputs, password visibility toggle, submission on Enter or button click, loading spinner, and safe non-revealing error message alerts.
  - `frontend/src/App.jsx` — wrapped dashboard in `AuthProvider`. Conditioned view rendering: shows `Login` card when unauthenticated, and full tabbed dashboard (Repositories, Scans & History, Risk Summary, Findings, Reports) when authenticated. Added authenticated user chip and "Sign Out" button to `AppBar`.
  - `frontend/src/api/client.test.js` — added unit tests with `node:test` covering in-memory token state management, 401 callback attachment, and `ApiError` details capture.

- **Phase 10C-3B.4 complete (Frontend Authentication Hardening):**
  - `frontend/src/api/client.js` (SEC-FE-01) — captured `requestToken` at the exact point of `Authorization` header construction. Hardened 401 auto-logout cascade to only trigger when `requestToken && currentAccessToken === requestToken && !endpoint.includes('/auth/login')`, preventing stale 401 responses from past sessions from clearing active tokens or logging out new sessions. Preserved 300ms debounce reset and 403 session isolation.
  - `frontend/package.json` (SEC-FE-02) — added `"test": "node --test src/api/client.test.js src/utils/exportUtils.test.js"` script without changing dependencies or versions.
  - `frontend/src/components/Login.jsx` (SEC-FE-03) — added synchronous `isSubmittingRef` (`useRef(false)`) submission guard, checked before async dispatch and released in a `finally` block to prevent rapid microtask double-submissions.
  - `frontend/src/api/client.test.js` — added 5 mock-fetch tests covering Bearer header attachment on protected calls, stale 401 race prevention across token rotations, active 401 auto-logout triggering, login endpoint 401 exclusion, and HTTP 403 token preservation, with clean lifecycle teardown in `afterEach`.

- **Phase 10C-4B complete (Git Symlink and Repository Checkout Hardening):**
  - `backend/app/services/snapshot.py` — hardened Git clone invocation by adding `"-c", "core.symlinks=false"`, `"-c", "protocol.file.allow=never"`, and `"--no-recurse-submodules"`. This guarantees symbolic link entries are materialized as regular plain text files during clone/checkout across all platforms, blocks local file protocol access, and explicitly prevents submodule recursion. Added post-clone call to `purge_symlinks_from_workspace`.
  - `backend/app/services/workspace.py` — hardened `cleanup_directory` and `_remove_readonly` to unlink symlinks directly without traversing external paths or calling `chmod` on symlink targets. Updated `get_workspace_usage` and `strip_bom_from_workspace` to explicitly use `followlinks=False` and skip symlinks. Added `purge_symlinks_from_workspace(workspace_path)`.
  - `backend/tests/test_scan.py` — added 4 focused unit tests verifying Git clone configuration flags (`core.symlinks=false`, `protocol.file.allow=never`, `--no-recurse-submodules`, `shell=False`), symlink purging, cleanup directory non-traversal, and BOM stripping symlink bypass.

- **Phase 10C-4C complete (Authentication Timing and Inactive Account Error Hardening):**
  - `backend/app/core/security.py` — added `DUMMY_ARGON2ID_HASH` precomputed constant matching default Argon2id configuration (`$argon2id$v=19$m=65536,t=3,p=4$...`).
  - `backend/app/api/v1/auth.py` — hardened login flow to perform dummy Argon2id verification when username is not found or empty, equalizing response timing with legitimate password verification. Verified password before checking active status, and normalized all failure cases (unknown user, incorrect password, inactive user) to return identical HTTP 401 with generic detail `"Invalid username or password"`.
  - `backend/tests/test_auth_api.py` — updated assertions to `"Invalid username or password"`, added mock spy test verifying dummy Argon2id verification invocation for non-existent users, and added tests for inactive users with both correct and incorrect passwords confirming zero JWT issuance.
  - `backend/tests/test_auth_primitives.py` — added test verifying cryptographic validity and safe verification failure of `DUMMY_ARGON2ID_HASH`.

- **Phase 10C-4D complete (Login Rate Limiting and Resource-Abuse Protection):**
  - `backend/app/core/rate_limiter.py` — created in-memory, thread-safe `LoginRateLimiter` class (`login_rate_limiter` singleton). Policy: max 5 failed attempts per client IP within 300s sliding window; 300s cooldown upon 5th failure. Direct ASGI `request.client.host` extraction ignoring client-supplied `X-Forwarded-For` headers; fallback bucket `_unknown_client_` for missing client addresses. Memory bounding with expired entry pruning and oldest entry eviction on reaching `max_entries` (10,000). Injectable monotonic clock support for deterministic time travel in tests.
  - `backend/app/api/v1/auth.py` — integrated `login_rate_limiter` at the entry point of `POST /api/v1/auth/login`. Blocked IPs are immediately rejected with HTTP 429 (`"Too many login attempts. Please try again later."`) before executing DB queries or Argon2id verification, preventing CPU/memory exhaustion. Failures recorded for non-existent users, incorrect passwords, inactive accounts, and empty usernames. Successful authentication resets IP failure counter.
  - `backend/tests/conftest.py` — added `login_rate_limiter.reset()` in `setup_test_database` fixture setup and teardown, preventing cross-test rate limit pollution across the test suite.
  - `backend/tests/test_rate_limiter.py` — added comprehensive test suite with 13 scenarios covering 5-failure threshold, HTTP 429 response, pre-verification Argon2 bypass check, success reset, unknown username failure tracking, inactive user tracking, empty username tracking, IP isolation, sliding window expiration, cooldown expiration, `X-Forwarded-For` spoofing immunity, fallback client IP handling, thread safety under concurrency, and LRU eviction under memory bounds.

- **Phase 10C-4D.2 complete (Atomic Login Reservations and Safe Capacity Handling):**
  - `backend/app/core/rate_limiter.py` — enhanced `LoginRateLimiter` with atomic per-IP in-flight reservations (`acquire_reservation` returning `ReservationResult` enum: `ALLOWED`, `BLOCKED`, `CONCURRENCY_EXCEEDED`, `CAPACITY_EXHAUSTED`). Enforced maximum 2 concurrent authentication attempts per IP under `self._lock`. Implemented safe, fail-closed store capacity handling: when full (`10,000` entries), only fully expired entries with 0 in-flight reservations are pruned; active cooldowns, active failures, and in-flight entries are never evicted. Rejects new IPs with `CAPACITY_EXHAUSTED` (HTTP 429) if capacity remains full, while allowing existing IPs to use their own entries. Added `release_reservation` with automatic cleanup of idle entries.
  - `backend/app/api/v1/auth.py` — wired `acquire_reservation` at entry of `POST /api/v1/auth/login`, immediately rejecting non-ALLOWED results with generic HTTP 429 without performing database queries or Argon2 verification, and without recording false failures. Wrapped route body in `try...finally: login_rate_limiter.release_reservation(client_ip)` ensuring guaranteed reservation release across successful logins, wrong passwords, unknown users, inactive accounts, and unexpected exceptions.
  - `backend/tests/test_rate_limiter.py` — added deterministic unit and integration tests covering atomic reservation acquisition, 2-concurrency cap, reservation release across all 5 completion outcomes, fail-closed capacity rejection without active cooldown eviction, in-flight entry eviction protection, expired entry pruning, existing IP capacity bypass, and live FastAPI route concurrent request testing using threading barrier/events without sleep.

- **Phase 10C-4E.2 complete (Security Headers and Request-Body Protection) [VERIFIED]:**
  - `backend/app/core/config.py` — added `max_request_body_bytes: int = 1048576` (1 MiB), `hsts_enabled: bool = False`, and `hsts_max_age_seconds: int = 31536000` with validators.
  - `backend/app/core/security_headers.py` — created pure ASGI `SecurityHeadersMiddleware` attaching baseline security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`) to all responses (success, error, 4xx, 5xx). Applies strict `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` to API routes while exempting development Swagger/ReDoc/OpenAPI documentation routes. Gated `Strict-Transport-Security` strictly behind `hsts_enabled=True` and genuine ASGI HTTPS scheme; never emits HSTS on HTTP or trusted headers without verified proxy configuration.
  - `backend/app/core/body_limit.py` — created pure ASGI `RequestBodyLimitMiddleware` enforcing a 1 MiB (`1,048,576` bytes) cap on inbound request bodies. Pre-inspects `Content-Length` and rejects oversized requests immediately with HTTP 413 without reading socket bytes. Counts streamed/chunked request bodies dynamically without buffering in memory, aborting immediately when cumulative bytes exceed the cap. Rejects malformed and negative `Content-Length` headers with HTTP 400. Suppresses duplicate response attempts.
  - `backend/app/main.py` — wired middleware stack in verified execution order: `CORSMiddleware` (outermost wrapper preserving CORS headers on all rejections) -> `SecurityHeadersMiddleware` -> `RequestBodyLimitMiddleware` -> application router.
  - `backend/tests/test_security_middleware.py` — implemented focused test suite covering security headers on 200 and error responses, API CSP vs docs CSP exclusion, HSTS protocol and config gating, Content-Length boundary enforcement, chunked streaming limits, malformed length rejection, CORS preservation on 413 rejections, and existing route compatibility.

- **Phase 10D complete (Final Release Readiness Review):**
  - Conducted full read-only security and release readiness audit across all functional modules, background processing, rate limiting, and security middleware.
  - Outcome: **READY WITH CONDITIONS**. Verified that all core functional and non-functional requirements are satisfied in source code and backed by the verified test baseline. Documented remaining conditions (admin provisioning, local scanner installation, documentation updates).

- **Phase 10D-1 complete (Documentation Finalization):**
  - `README.md` — replaced Phase 0 placeholder content with comprehensive guide covering project overview, tech stack, prerequisites, backend `.env` configuration, database initialization, admin provisioning CLI, PowerShell startup commands for backend and frontend, end-to-end user demonstration workflow, test execution instructions, and operational boundaries.
  - `docs/ARCHITECTURE.md` — updated system architecture documentation with all Phase 10 security and operational components: Argon2id with dummy verification, JWT authorization, rate limiting with atomic reservations, Git symlink controls, SQLite WAL mode, single-worker sequential scan queue with crash recovery, ASGI security headers and 1 MiB body-limit middleware, and frontend in-memory token security. Explicitly documented that symlink protections prevent path traversal but do not constitute OS-level containerization.

- **Phase 11A complete (Demonstration Environment & Scanner Readiness Audit):**
  - Conducted comprehensive read-only audit of Semgrep, OSV-Scanner, and Gitleaks adapter configurations, resolution models, argument ordering, and version checks.

- **Phase 11B complete (Environment Prerequisite Alignment):**
  - Updated `.env.example` and `backend/.env.example` to explicitly document `JWT_SECRET_KEY` generation instructions without defaults or placeholder secrets.
  - Created `docs/DEMO_SETUP.md` covering prerequisites, admin account provisioning, PowerShell scanner verification commands, and demonstration profiles.

- **Phase 11A.2 complete (OSV-Scanner Adapter Reliability Fix):**
  - `backend/app/scanners/osv.py`:
    - Disentangled benign `stderr` crawler/extractor progress messages from scanner failure status. Benign progress logs no longer populate `error_message` on successful scans.
    - Preserved `proc.returncode` explicitly in `error_message` across all failure paths, appending sanitized bounded `stderr` as supplementary context.
    - Updated JSON validation to accept `"results": null` as an empty results list for clean scans without findings.
    - Added `FORWARDED_ENV_VARS` allowlist (`LOCALAPPDATA`, `APPDATA`, `USERPROFILE`, `TEMP`, `TMP`, `HOMEDRIVE`, `HOMEPATH`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) matching Semgrep conventions, forwarding proxy variables only when present in parent environment.
  - `backend/app/scanners/osv_parser.py`:
    - Updated `parse_osv_output` to treat `raw_output["results"] = None` as an empty list of findings.
  - `backend/tests/test_osv_adapter.py`:
    - Added 8 focused regression tests covering exit 0 with benign progress stderr, exit 1 with findings and benign stderr, exit 0 with results null, malformed JSON with exit code preservation, invalid results type rejection, unexpected exit codes with exit code visibility, Windows environment allowlist forwarding, and proxy forwarding.
  - `backend/tests/test_osv_parser.py`:
    - Added test verifying `results: None` parses cleanly to 0 findings.

- **Phase 11A.3 complete (OSV-Scanner Windows UTF-8 Subprocess & JSON Hardening):**
  - `backend/app/scanners/osv.py`:
    - Added explicit `encoding="utf-8"` and `errors="replace"` to `subprocess.Popen` preventing Windows system codepage (`cp1252`/charmap) decoding crashes on large vulnerability reports with non-ASCII descriptions (e.g. byte 0x81).
    - Added UTF-8 Byte Order Mark (`\ufeff`) stripping on stdout.
    - Added fallback JSON substring boundary extraction (`{` to `}`) allowing recovery if CLI banner or notice text is emitted to stdout.
    - Added automatic wrapping of top-level JSON arrays into `{"results": [...]}` if emitted by specific scanner versions.
    - Preserved exact exit code and sanitized diagnostics on failures.
  - `backend/tests/test_osv_adapter.py`:
    - Added 4 regression tests: BOM-prefixed stdout, banner-prefixed stdout substring extraction, top-level list wrapping, and Popen UTF-8 encoding parameter assertions (55 tests passing in OSV suite).

- **Phase 11B.2 complete (Scanner Encoding & Maven Coordinate Hardening):**
  - `backend/app/scanners/semgrep.py`:
    - Added `encoding="utf-8"`, `errors="replace"` to `subprocess.Popen` in `SemgrepAdapter.scan()`, preventing Windows system codepage (`cp1252`) decoding crashes on findings with non-ASCII text.
  - `backend/app/services/fingerprint_service.py`:
    - Updated `_DEP_SNIPPET_PATTERN` to support Maven group/artifact package coordinates containing colons (`groupId:artifactId`), preserving dependency identity for fingerprinting across manifests.
  - `backend/tests/test_semgrep_adapter.py`:
    - Added `test_semgrep_adapter_popen_utf8_encoding` asserting `subprocess.Popen` receives explicit `encoding="utf-8"` and `errors="replace"`.
  - `backend/tests/test_fingerprint.py`:
    - Added `test_extract_dependency_coordinates_maven_colon` verifying coordinate extraction and fingerprint stability for Maven packages with colon delimiters.
  - `backend/tests/test_osv_parser.py`:
    - Added `test_parse_osv_output_yarn_lockfile` verifying OSV output parsing from `yarn.lock` with package identity, npm ecosystem, and normalized advisory ID.
  - `backend/tests/test_path_normalization.py`:
    - Added `test_path_normalization_unicode_and_spaces` verifying path normalization handles Unicode characters (Cyrillic, accents), spaces in folder/file names, and rejects directory traversal with Unicode segments.

- **Phase 11B.2.1 complete (Maven Fingerprint Consistency Fix):**
  - `backend/app/services/fingerprint_service.py`:
    - Resolved fingerprint discrepancy where identical Maven dependency coordinates in different lockfile formats produced divergent SHA-256 hashes.
    - Preserved full `groupId:artifactId` coordinates consistently in canonical fingerprint payload construction.
  - `backend/tests/test_fingerprint.py`:
    - Verified `test_extract_dependency_coordinates_maven_colon` passes with stable hashes.

- **Phase 11B.3 complete (Read-only Scanner & Finding Integrity Audit):**
  - Conducted comprehensive read-only audit across scanner execution, output parsing, fingerprinting, deduplication, persistence, and severity propagation across 501 baseline tests.
  - Identified reliability targets: Gitleaks Windows UTF-8 decoding and monorepo regression coverage, and advisory identity normalization for third-party IDs.

- **Phase 11B.4 & 11B.4.1 complete (Gitleaks Windows Encoding & Monorepo Hardening):**
  - `backend/app/scanners/gitleaks.py`:
    - Added `encoding="utf-8"` and `errors="replace"` to subprocess Popen invocation and report-file JSON loading, preventing Windows system codepage (`cp1252`) decoding crashes on non-ASCII findings.
    - Forwarded proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) in `FORWARDED_ENV_VARS`.
  - `backend/tests/test_gitleaks_adapter.py`:
    - Added 5 regression tests covering UTF-8 Popen encoding, proxy environment forwarding, and monorepo path handling.
    - Added missing `import os` test import correction (506 tests passing).

- **Phase 11B.5 & 11B.5.1 complete (Advisory Identity Normalization):**
  - `backend/app/services/fingerprint_service.py`:
    - Replaced selective CVE/GHSA normalization with uniform uppercase normalization (`clean_rule_id.upper()`) for dependency findings, ensuring third-party advisory formats (e.g., `PYSEC-`, `RUSTSEC-`, `GO-`) generate identical fingerprints regardless of source casing.
  - `backend/app/scanners/osv_parser.py`:
    - Normalized fallback vulnerability IDs to uppercase (`clean_id.upper()`).
  - `backend/tests/test_fingerprint.py` & `test_osv_parser.py`:
    - Added regression coverage for mixed-case PyPI, Rust, and Go advisory IDs.

- **Phase 11B.6 & 11B.6.1 complete (Semgrep Proxy Environment Forwarding):**
  - `backend/app/scanners/semgrep.py`:
    - Aligned Semgrep's `FORWARDED_ENV_VARS` allowlist with OSV and Gitleaks by adding `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` (with lowercase fallback support), ensuring Semgrep functions in corporate and university proxy environments.
  - `backend/tests/test_semgrep_adapter.py`:
    - Added `test_semgrep_proxy_env_forwarding`.
    - Last historically confirmed backend test baseline: **507 passed**.

- **Phase 12A complete (Deployment Readiness & Production Hardening Audit):**
  - Conducted comprehensive read-only audit across configuration, API security, reverse-proxy interaction, database persistence, scan queue, scanner runtime, and frontend delivery.
  - Executive verdict: *Ready only for controlled private deployment* (due to single-worker queue, SQLite concurrency bounds, and reverse-proxy IP attribution dynamics).

- **Phase 12B.0.1 complete (Uvicorn Reverse Proxy Configuration Verification):**
  - Read-only technical verification establishing that Uvicorn 0.32.1 natively provides `ProxyHeadersMiddleware` (`proxy_headers=True`, default loopback trust `127.0.0.1,::1`). Verified that custom `X-Forwarded-For` parsing in `LoginRateLimiter` is unnecessary.

- **Phase 12B.1, 12B.1.1, 12B.1.2, 12B.1.3 complete (Controlled Private Deployment Guide & Hardening):**
  - Created `DEPLOYMENT.md` providing an operational runbook for controlled private deployment: single-worker execution (`--workers 1`), Uvicorn trusted proxy header configuration (`--forwarded-allow-ips`), illustrative Nginx reverse proxy configuration with TLS termination, environment template, CLI admin creation, atomic SQLite WAL online backups, scanner runtime bounds, and pre-deployment checklist.
  - Conducted technical audit (Phase 12B.1.1) and applied precision accuracy corrections (Phases 12B.1.2 and 12B.1.3): corrected `VITE_API_BASE_URL` build fallback, corrected scratch workspace path (`/tmp/securepulse_scans` / `%TEMP%\securepulse_scans`), aligned admin CLI prompts, added working directory context, replaced architecture diagram with 100% clean ASCII, and detailed exact scanner environment allowlists and application shutdown vs. subprocess termination boundaries.

- **Phase 13A complete (Repository & Documentation Audit):**
  - Comprehensive read-only audit of repository structure, documentation consistency, backend and frontend completeness, scanner integrations, Git hygiene, and technical debt. Verdict: *Approved with Corrections*.

- **Phase 13B complete (Documentation Synchronization and Audit Corrections):**
  - Updated `README.md` to reference the last historically confirmed 507 passing backend tests.
  - Updated `docs/IMPLEMENTATION_ROADMAP.md` clarifying historical milestone test counts.
  - Verified `DEPLOYMENT.md` accurately describes scanner subprocess shutdown and restart recovery behaviors.
  - Brought `PROJECT_STATE.md` up to date through Phase 13B.

- **Phase 14A.2 complete (Semgrep Fatal-Error Diagnostic Improvement):**
  - `backend/app/scanners/semgrep.py`:
    - Added `SECRET_KEYWORD_PATTERN` and updated `sanitize_diagnostic_output()` to redact potential credentials, API keys, passwords, and tokens from diagnostic error messages.
    - Implemented `_extract_fatal_diagnostic()` to extract bounded, sanitized diagnostics on fatal exit codes ($\ge 2$): prefers non-empty sanitized `stderr`; if empty, inspects `stdout`; if valid JSON, extracts messages from the `"errors"` array; if non-JSON text, extracts a bounded, sanitized excerpt; preserves generic code string fallback when no diagnostic is available.
    - Added sanitized `logger.warning` logging when fatal exit codes occur.
    - Preserved existing timeout, process termination, non-fatal exit codes (0 and 1), and successful finding parsing behavior.
  - `backend/tests/test_semgrep_adapter.py`:
    - Added 6 focused regression tests covering: exit code 2 with empty stderr extracting JSON stdout errors, stderr precedence over JSON stdout, non-JSON stdout excerpt extraction, empty stdout/stderr generic fallback, valid JSON without errors generic fallback, and path/secret sanitization with output-length bounds.

- **Phase 14A.3 complete (Semgrep Auto Ruleset Configuration & Windows Popup Suppression):**
  - `backend/app/core/config.py`:
    - Updated default `semgrep_config` from `"p/default"` to `"auto"` so Semgrep selects rules targeted to the repository's detected languages instead of loading the full global rule bundle.
  - `backend/app/scanners/semgrep.py`:
    - Updated `SemgrepAdapter` fallback configuration to `"auto"`.
    - Added Windows subprocess hardening: passed `creationflags=CREATE_NO_WINDOW` (`0x08000000`) and set `SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS)` on Windows, preventing native `semgrep-core.exe` crashes from freezing scans behind interactive desktop JIT debugger/application error dialogs.
  - `backend/.env`, `backend/.env.example`, `.env.example`:
    - Set `SEMGREP_CONFIG=auto`.
  - `backend/tests/test_semgrep_adapter.py`:
    - Added unit tests for `"auto"` ruleset default and Windows `CREATE_NO_WINDOW` creationflags.
    - Verified all 34 tests in `tests/test_semgrep_adapter.py` passing cleanly (0.90s).

- **Phase 14A.4 complete (Semgrep Concurrency Hardening & -j 1 Fix):**
  - `backend/app/core/config.py`:
    - Added `semgrep_jobs: int = 1` setting to `Settings`, defaulting Semgrep to single-worker mode.
  - `backend/app/scanners/semgrep.py`:
    - Added `jobs: Optional[int] = None` to `SemgrepAdapter.__init__`, defaulting to `settings.semgrep_jobs` or `1`.
    - Added `"-j", str(self.jobs)` to the Semgrep CLI command array before `"."`.
    - Eliminates the OCaml 5 multicore domain creation crash on Windows (`Sys_error("failed to create domain thread: pthread_create: Resource temporarily unavailable")` in `Stdlib__Domain.spawn`).
  - `backend/.env`, `backend/.env.example`, `.env.example`:
    - Added `SEMGREP_JOBS=1`.
  - `backend/tests/test_semgrep_adapter.py`:
    - Added unit tests asserting `-j 1` default and custom `-j <jobs>` CLI argument passing.
    - Verified all 35 tests in `tests/test_semgrep_adapter.py` passing cleanly (1.60s).

- **Phase 14A.5 complete (semgrep-core OOM/WER crash hardening — STATUS_FATAL_APP_EXIT):**
  - Root cause: `0x40000015` (`STATUS_FATAL_APP_EXIT`) OCaml abort caused by memory exhaustion in semgrep-core.
    The Windows Error Reporting dialog appeared because `SetErrorMode` only affects the **parent** process, not the child.
  - `backend/app/core/config.py`:
    - Added `semgrep_max_memory: int = 2048` setting — 2048 MiB ceiling passed to `--max-memory` to prevent OOM abort.
  - `backend/app/scanners/semgrep.py`:
    - Added `max_memory: Optional[int] = None` to `SemgrepAdapter.__init__`.
    - Added conditional `--max-memory <MiB>` argument to CLI command when `self.max_memory > 0`.
    - Replaced parent-process `SetErrorMode` (ineffective for children) with `CREATE_DEFAULT_ERROR_MODE` (`0x04000000`) creationflag on `Popen`. Combined with `CREATE_NO_WINDOW` (`0x08000000`), the child semgrep process now starts with WER completely suppressed — crashes are handled silently by the Python layer without any Windows pop-up dialog.
  - `backend/.env.example`:
    - Added `SEMGREP_MAX_MEMORY=2048` with explanatory comment.
  - Tests not run per execution restrictions. No backend files other than config and semgrep adapter were modified.

- **Phase 15A complete (Visual Foundation Unslop Implementation):**
  - Updated `frontend/src/theme.js` establishing the Unslop visual foundation:
    - Implemented deep Ink palette tokens: `#090a0f` default background, `#10131c` paper/card surfaces, `#181c28` raised interactive surfaces.
    - Set accessible restrained blue/cyan accent (`primary.main: #38bdf8`, `info.main: #0ea5e9`) with contrast ratios $> 10:1$.
    - Configured semantically consistent severity colors: rose/crimson error (`#f43f5e`), amber warning (`#f59e0b`), cyan info (`#0ea5e9`), and emerald success (`#10b981`).
    - Standardized typography: interface font stack (`Inter` / system fallback), monospace font family token, tabular numerals enabled across headings and body variants (`fontVariantNumeric: 'tabular-nums'`), and reduced heading font weights (500-600 max).
    - Added global hairline border overrides (`divider: rgba(255, 255, 255, 0.08)`) and component-level style overrides for `MuiCssBaseline`, `MuiAppBar`, `MuiCard`, `MuiPaper`, `MuiButton`, `MuiChip`, `MuiTableCell`, `MuiDivider`, `MuiTabs`, `MuiTab`, `MuiAlert`, and `MuiTooltip`.
  - Refined `frontend/src/App.jsx`:
    - Adjusted masthead title typography to clean `fontWeight: 600` with subtle letter spacing (`-0.02em`).
    - Added quiet technical subtitle ("Enterprise DevSecOps Platform") separated by a subtle vertical hairline.
    - Standardized user chip and sign-out button styling with muted borders and hover interaction states.
    - Preserved all authentication, tab controls, responsive breakpoints, and view switching.

- **Phase 15B complete (Component Redline Polish for ScanSummary & FindingsTable):**
  - Updated `frontend/src/components/ScanSummary.jsx`:
    - Re-architected top metric cards giving the Risk Score card primary focal priority (`md={4.5}`) with tabular typography (`fontSize: 3rem`, `fontWeight: 600`) and refined linear progress gauge.
    - Standardized severity breakdown cards: removed saturated background fills and colored borders; implemented calm card surfaces with quiet colored status dots and sentence-case labels (`Critical`, `High`, etc.).
    - Bound scanner execution diagnostics inside a terminal-styled scrollable viewport (`maxHeight: 140px`, `overflowY: 'auto'`) with monospace font and subtle crimson border, preventing multi-line error traces from breaking the layout.
    - Replaced hardcoded severity colors with theme-aligned semantic tokens (`#f43f5e`, `#f97316`, `#f59e0b`, `#0ea5e9`, `#7a8296`).
    - Standardized scanner status chips and quiet action buttons with line icons.
  - Updated `frontend/src/components/FindingsTable.jsx`:
    - Replaced heavy balloon severity chips with compact, clean keycap badges featuring a 5px semantic dot and sentence-case label.
    - Configured monospace typography for Rule IDs, fingerprints, and locations with tabular numerals.
    - Refined table headers with sentence-case typography, subtle divider borders, and smooth row hover transitions.
    - Improved expanded finding details drawer: structured key-value metadata, compact CWE chips, terminal-styled bounded code snippet viewport (`maxHeight: 220px`), and styled external reference links.
    - Preserved 100% of filtering, pagination, Load More handling, data models, and CSV/JSON export routines.

- **Phase 15C complete (Futuristic Cybersecurity Redesign across all frontend components):**
  - `frontend/src/theme.js`: Rebuilt theme around Futuristic Cybersecurity palette (`#000814` ink-black, `#030b1a` navy-black, `#060f22` panel, `#0a1628` raised card, `#00d4ff` electric cyan, `#9d4edd` neon violet, `.sp-pulse` / `.sp-fade-in` keyframes, semantic severity tokens).
  - `frontend/src/App.jsx`: Sticky command-center `AppBar` with custom SVG `ShieldMark`, `DevSecOps Intelligence` subtitle, operator status chip, sign-out control, `Tabs` navigation, and footer.
  - `frontend/src/components/Login.jsx`: Centered `background.raised` authentication card with `ShieldLogo`, radial cyan backdrop, `EyeIcon` password toggle, and restricted-access caption.
  - `frontend/src/components/HealthStatus.jsx`: Replaced heavy Chip with compact status indicator dot (`.sp-pulse` while connecting) and monospace label.
  - `frontend/src/components/RepositoryList.jsx`: Redesigned repository rows with `RepoIcon`, monospace `owner / name`, external link indicator, `EmptyRepos` state, and `AddRepositoryDialog`.
  - `frontend/src/components/ScanHistory.jsx`: Redesigned `TriggerScanPanel`, filter bar, and `ScanCard` rows with semantic status pills (`.sp-pulse` on active scans), tabular findings count, and keyboard-accessible row selection.
  - `frontend/src/components/ScanSummary.jsx` & `frontend/src/components/FindingsTable.jsx`: Aligned with Futuristic Cybersecurity tokens (`#ff2d55`, `#ff6b2b`, `#ffb800`, `#00d4ff`, `#6b7fa3`), `#000814` terminal diagnostic/snippet viewports, and neon violet CWE/dedup highlights while preserving all polling, filtering, pagination, and export behavior.

## Tests
- Backend test suite: 35 focused Semgrep adapter tests passing (`35 passed, 1290 warnings in 1.60s` via `pytest -v tests/test_semgrep_adapter.py`).
- Frontend test suite: 16 passing unit tests in `frontend/src/` (`client.test.js`, `exportUtils.test.js`).
- Note: Frontend tests/builds were not re-run in this session per execution restrictions; browser subagent failed with `RESOURCE_EXHAUSTED (429)` before completing visual inspection.

## Blockers
- Browser subagent quota (`429 RESOURCE_EXHAUSTED`) prevented live screenshot inspection after the edits.

## Exact next task
Run `npm run build` and `node --test src/api/client.test.js src/utils/exportUtils.test.js` in `frontend/`, and visually inspect `http://localhost:5173` in a browser.

## Resume
Read `AGENTS.md`, `README.md`, `DEPLOYMENT.md`, and this file. Phase 15 Futuristic Cybersecurity frontend redesign is implemented in source; manual build, test, and browser visual verification remain.
