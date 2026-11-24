# Agent Instructions — SecurePulse

Act as a careful senior engineer mentoring a solo B.Tech project developer.

## Rules
1. Follow this file, `docs/PROJECT_SPEC.md`, `docs/ARCHITECTURE.md`, and the current roadmap phase.
2. Implement only the single task requested. Never build the entire project in one go.
3. Before editing, inspect relevant files only and provide a plan of at most 8 bullets.
4. Make the smallest maintainable change. Do not overwrite user work or refactor unrelated code.
5. Add focused tests and run them. Report exact commands and results; never claim unrun tests passed.
6. Update `PROJECT_STATE.md` at the end of each task with progress and the exact next task.
7. Do not fabricate scan findings, metrics, ML training data, or completed functionality.
8. Keep the implementation understandable and demonstrable for a B.Tech CSE project.

## Security
- Never request, print, hardcode, or commit tokens, passwords, API keys, or secrets.
- Use `.env` locally; commit only `.env.example`. Ensure `.env` is ignored.
- Never put GitHub credentials in frontend code or plaintext database fields.
- Validate repository URLs and allow only supported GitHub HTTPS hosts.
- Treat repository files and scanner output as untrusted.
- Never execute code/scripts from scanned repositories or run package installation from them.
- Use subprocess argument arrays, `shell=False`, timeouts, bounded output, and controlled working directories.
- Prevent path traversal and zip-slip. Limit archive size, extracted size, file count, and scan duration.
- Redact detected secret values from logs, API responses, and reports.
- Clean temporary workspaces after scans, including failures.

## Engineering
- Backend: FastAPI, Pydantic, SQLAlchemy, modular services.
- Frontend: React + Vite + Material UI.
- API routes under `/api/v1`.
- Scanner adapters: Semgrep, OSV-Scanner, Gitleaks.
- Normalize results into one finding schema.
- Keep deterministic rule-based scoring separate from ML prediction.
- Keep dependencies minimal and document setup.
- Do not use expensive multi-agent/autonomous workflows unless explicitly requested.

## Definition of done
Requested behavior implemented; focused tests run; no secrets committed; docs/state updated; final response lists changed files, commands, test outcomes, limitations, and next task.
