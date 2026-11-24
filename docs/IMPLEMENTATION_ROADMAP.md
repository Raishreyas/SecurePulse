# Incremental Roadmap

Do not skip phases. One task per agent session.

## Phase 0 — Environment/repository
Verify Python, Node/npm, Git; create repo structure; add docs, README, .gitignore, `.env.example`. Acceptance: versions recorded, no secrets committed.

## Phase 1 — Backend skeleton
FastAPI app, `/api/v1/health`, settings, local CORS, SQLAlchemy SQLite setup, pytest. Acceptance: server starts and health test passes.

## Phase 2 — Frontend skeleton
Vite React app, MUI, theme, app shell/navigation, API client, health indicator. Acceptance: frontend starts and calls backend health; no fake security metrics.

## Phase 3 — Repository registration
Repository model/schemas; strict GitHub URL validation; create/list/detail endpoints; basic UI. Test invalid hosts and persistence.

## Phase 4 — Scan lifecycle
Scan model/status, public GitHub snapshot retrieval, commit SHA, bounded temporary workspace and cleanup. Never execute repository code.

## Phase 5 — Semgrep
Check CLI/version; adapter/parser; normalized findings and persistence; parser fixtures plus one real controlled scan.

## Phase 6 — OSV-Scanner and Gitleaks
Separate adapters, tests, per-tool status, secret redaction.

## Phase 7 — Deduplication and risk
Stable fingerprint, deterministic explainable score, tests, summary endpoint. (Completed: fingerprinting service, cross-scanner deduplication service, severity-based risk scoring 0-100, scan summary API, 214 tests passing).

## Phase 8 — Dashboard/reports
Real API-backed pages, filters, loading/error/empty states, charts, JSON/CSV export.

## Phase 9 — ML experiment
Only with trustworthy labeled data. Document source/features/splits/baseline/metrics; keep predictions separate from rule score.

## Phase 10 — Hardening/demo
Security review, tests, setup guide, controlled demo repo, known limitations. README must describe actual implementation, not plans.

---
*Note: Test counts in roadmap milestone descriptions reflect historical checkpoints at the time each milestone was reached. Subsequent hardening phases (Phases 10 through 11) expanded backend test coverage to 507 historically confirmed passing tests.*
