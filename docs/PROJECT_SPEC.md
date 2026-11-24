# SecurePulse — Product Specification

## Identity
SecurePulse — Intelligent DevSecOps Risk Analysis Platform. Solo B.Tech CSE project. IDE: Google Antigravity. Frontend: React + Vite + Material UI. Backend: Python + FastAPI. Initial database: SQLite/SQLAlchemy. Source integration: GitHub.

## Goal
Connect to a GitHub repository, obtain a source snapshot safely, run security scanners, normalize and deduplicate findings, calculate explainable risk scores, and display results in a dashboard.

## Target workflow
1. User submits a GitHub repository URL.
2. Backend validates URL/host.
3. Public repository snapshot is retrieved; private access is deferred until secure authorization exists.
4. Scanners run in a controlled workspace: Semgrep (code), OSV-Scanner (dependencies), Gitleaks (secrets).
5. Adapters parse native output into a common finding schema.
6. Findings are normalized and deduplicated.
7. Deterministic risk score (0–100) and explanation are generated.
8. Dashboard shows scan status, severity, findings, file/package locations, and references.
9. Scan history is persisted; JSON/CSV report can be exported.

## Functional requirements
- Register/list/view GitHub repositories; reject malformed URLs and unsupported hosts.
- Create scans with queued/running/completed/failed status and timestamps.
- Expose scan status and scan details through API.
- Each scanner adapter detects executable availability and reports unavailable/timeout/error accurately.
- Common finding fields: id, scan_id, tool, rule_id/vulnerability_id, title, description, severity, file_path, line range, package name/version, fixed version, references, fingerprint, confidence, redacted raw metadata, timestamp.
- Deduplicate with a documented stable fingerprint.
- Risk score must be deterministic, bounded 0–100, explainable, and must not guess missing attributes.
- Dashboard must distinguish zero findings from scanner unavailable/failure.
- Persist repository, scan, and finding records.
- Export JSON/CSV first; PDF is optional later.

## Planned ML (later phase only)
Use Scikit-learn only after obtaining a defensible labeled dataset. Document provenance, features, target, split, baseline, precision/recall/F1/confusion matrix, and class imbalance. Prevent leakage. Keep ML prediction/confidence separate from rule-based score. If no suitable dataset exists, label ML experimental or defer it. Never invent labels or claim unmeasured accuracy.

## Non-functional requirements
Security, reliability, performance limits, maintainability, usability, explainability, and documented local setup.

## Out of scope for first MVP
Production SaaS, multi-tenant auth, Kubernetes, automatic code modification, executing repository code, enterprise SSO/billing, and guaranteed private-repository support before secure authorization is implemented.

## MVP acceptance
A public GitHub repository can be registered; a scan lifecycle can be started and queried; at least one installed scanner produces real results on a controlled test repository; results are normalized/persisted; explainable scores are displayed; errors/unavailable tools are honest; focused tests and setup docs exist.
