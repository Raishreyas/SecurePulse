# SecurePulse — System Architecture

SecurePulse is an intelligent DevSecOps risk analysis platform built as a solo B.Tech Computer Science capstone project. This document outlines the system components, data flows, operational boundaries, and security architecture implemented across the platform.

---

## 1. High-Level System Architecture

```text
┌────────────────────────────────────────────────────────┐
│                   Browser Client                       │
│           React 18 + Vite + Material UI                │
│       (In-memory JWT, AuthContext, Tabbed UI)          │
└───────────────────────────┬────────────────────────────┘
                            │ HTTP / JSON
                            ▼
┌────────────────────────────────────────────────────────┐
│                   FastAPI / ASGI                       │
│  ┌──────────────────────────────────────────────────┐  │
│  │ 1. CORSMiddleware (Outermost)                    │  │
│  ├──────────────────────────────────────────────────┤  │
│  │ 2. SecurityHeadersMiddleware (nosniff, DENY, CSP)│  │
│  ├──────────────────────────────────────────────────┤  │
│  │ 3. RequestBodyLimitMiddleware (1 MiB Cap)        │  │
│  ├──────────────────────────────────────────────────┤  │
│  │ 4. Auth Rate Limiter & In-Flight Reservations    │  │
│  └──────────────────────────────────────────────────┘  │
│                           │                            │
│  ┌────────────────────────▼─────────────────────────┐  │
│  │ API Routers (/api/v1)                            │  │
│  │  - /health (Public liveness)                     │  │
│  │  - /auth/login (Rate-limited, Argon2id, JWT)     │  │
│  │  - /auth/me (Protected admin profile)            │  │
│  │  - /repositories (Protected repo management)     │  │
│  │  - /scans (Protected scans, findings & summaries)│  │
│  └────────────────────────┬─────────────────────────┘  │
│                           │                            │
│  ┌────────────────────────▼─────────────────────────┐  │
│  │ Application Core & Services                      │  │
│  │  - ScanQueueManager (max_workers=1 background)   │  │
│  │  - SnapshotService (Bounded Git clone & symlink) │  │
│  │  - WorkspaceManager (Safe temp dir & process kill)│ │
│  │  - FindingService (Parsing & deduplication)      │  │
│  │  - FingerprintService (Deterministic SHA-256)    │  │
│  │  - RiskScoringService (Explainable 0–100 math)   │  │
│  └────────────────────────┬─────────────────────────┘  │
│                           │                            │
│  ┌────────────────────────▼─────────────────────────┐  │
│  │ Scanner CLI Adapters (shell=False subprocesses)  │  │
│  │  - SemgrepAdapter (Code SAST)                    │  │
│  │  - OSVScannerAdapter (Dependency lockfiles)      │  │
│  │  - GitleaksAdapter (Secrets with token redact)   │  │
│  └────────────────────────┬─────────────────────────┘  │
│                           │                            │
│  ┌────────────────────────▼─────────────────────────┐  │
│  │ Storage & Persistence (SQLite 3 + SQLAlchemy)    │  │
│  │  - WAL Journaling, Busy Timeout (5000ms), FKs    │  │
│  │  - Tables: users, repositories, scans, findings, │  │
│  │            scan_scanner_runs                     │  │
│  └──────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────┘
```

---

## 2. Component Structure & Directory Layout

```text
SecurePulse/
├── AGENTS.md               # Senior developer guidance & project constraints
├── PROJECT_STATE.md        # Single source of truth for phase progress & test baselines
├── README.md               # Setup, startup, user guide, and architectural overview
├── .env.example            # Environment configuration template
├── docs/
│   ├── PROJECT_SPEC.md     # Product specification & acceptance criteria
│   ├── ARCHITECTURE.md     # System architecture & security documentation (this file)
│   └── IMPLEMENTATION_ROADMAP.md # Phased milestone blueprint
├── backend/
│   ├── app/
│   │   ├── api/v1/         # REST API routers (health, auth, repositories, scans)
│   │   ├── cli/            # Admin provisioning CLI (create_admin.py)
│   │   ├── core/           # Security, config, rate limiter, middleware
│   │   ├── db/             # Database connection, WAL setup, schema migrations
│   │   ├── models/         # SQLAlchemy ORM models (User, Repository, Scan, Finding)
│   │   ├── scanners/       # CLI execution adapters & output parsers
│   │   ├── schemas/        # Pydantic request/response validation schemas
│   │   ├── services/       # Core business logic (queue, snapshot, workspace, scoring)
│   │   └── main.py         # Application factory, lifespan, and middleware registration
│   └── tests/              # Backend test suites (481 tests)
└── frontend/
    ├── src/
    │   ├── api/            # Centralized API client (client.js)
    │   ├── auth/           # React AuthContext, token management, useAuth
    │   ├── components/     # UI components (Login, Repositories, Scans, Findings)
    │   └── utils/          # Client-side export utilities (exportUtils.js)
    └── package.json        # Frontend scripts and dependencies
```

---

## 3. Data Entities & Relational Schema

1. **`users`**:
   - `id`: Integer primary key.
   - `username`: String (unique, max 64 chars).
   - `hashed_password`: String (Argon2id password hash).
   - `is_active`: Boolean.
   - `created_at`: DateTime.
2. **`repositories`**:
   - `id`: Integer primary key.
   - `owner`: String (GitHub repository owner).
   - `name`: String (GitHub repository name).
   - `github_url`: String (canonical HTTPS URL, unique).
   - `default_branch`: String (defaults to "main").
   - `created_at`: DateTime.
3. **`scans`**:
   - `id`: Integer primary key.
   - `repository_id`: Foreign key referencing `repositories.id` (on delete cascade).
   - `status`: String enum (`queued`, `running`, `completed`, `failed`).
   - `started_at`, `completed_at`: DateTime.
   - `commit_sha`: String (40-char commit hash extracted during clone).
   - `sanitized_error`: Text (truncated, path-sanitized diagnostic messages).
   - `scanner_name`: String (optional legacy scanner indicator).
   - `scanner_status`: String (`success`, `unavailable`, `timeout`, `failed`).
   - `findings_count`: Integer.
   - `created_at`: DateTime.
4. **`scan_scanner_runs`**:
   - Tracks individual scanner executions per scan.
   - `id`: Integer primary key.
   - `scan_id`: Foreign key referencing `scans.id`.
   - `scanner_name`: String (`semgrep`, `osv-scanner`, `gitleaks`).
   - `status`: String (`running`, `success`, `unavailable`, `timeout`, `failed`).
   - `findings_count`: Integer.
   - `execution_time_seconds`: Float.
   - `sanitized_error`: Text.
   - Unique constraint: `(scan_id, scanner_name)` prevents duplicate runs.
5. **`findings`**:
   - `id`: Integer primary key.
   - `scan_id`: Foreign key referencing `scans.id`.
   - `scanner_name`: String.
   - `rule_id`: String (tool-specific rule or vulnerability ID).
   - `message`: Text.
   - `description`: Text.
   - `severity`: String (`critical`, `high`, `medium`, `low`, `info`, `unknown`).
   - `confidence`: String.
   - `file_path`: String (repo-relative POSIX path).
   - `start_line`, `end_line`, `start_col`, `end_col`: Optional Integers.
   - `code_snippet`: Text (sanitized; secrets replaced with `[REDACTED SECRET MATCH]`).
   - `cwe`: String.
   - `references`: JSON list of URLs.
   - `fingerprint`: String (SHA-256 deduplication hash, indexed).
   - `created_at`: DateTime.

---

## 4. Security Architecture & Operational Boundaries

### 4.1 Authentication & Authorization
- **Argon2id Password Hashing**: Utilizes Argon2id (`$argon2id$v=19$m=65536,t=3,p=4`) via `pwdlib` with 64 MiB memory cost, 3 iterations, and 4 parallel threads.
- **Timing Enumeration Mitigation**: When a non-existent username is submitted to `/api/v1/auth/login`, the system evaluates a precomputed constant hash (`DUMMY_ARGON2ID_HASH`) before returning HTTP 401. This equalizes response timing with valid usernames and prevents attackers from enumerating accounts through timing differentials.
- **Unified Generic Errors**: Non-existent usernames, incorrect passwords, and inactive accounts return the exact same generic error message: `Invalid username or password`.
- **JWT Authorization**: Authenticated administrators receive an HS256-signed JWT access token with a 30-minute expiration (`exp`), valid `sub` claim (stringified user ID), and token-type validation (`type="access"`).
- **No Default Credentials**: The system does not auto-seed or ship with default admin credentials. Administrators must be provisioned interactively via `python -m app.cli.create_admin`.
- **Route Protection**: All administrative endpoints (`/repositories/*`, `/scans/*`) are protected with `Depends(get_current_admin)`. Only `/health` and `/auth/login` remain public.

### 4.2 Rate Limiting & Concurrency Control
- **Sliding-Window Rate Limiter**: Maximum 5 failed attempts per client IP within a 300-second window. A 300-second cooldown is enforced upon the 5th failure.
- **Atomic In-Flight Reservations**: Enforces a strict ceiling of **2 concurrent authentication requests per IP**. Requests acquire an in-flight slot under a shared `threading.Lock()` prior to database access or Argon2 computation; exceeding requests are immediately rejected with `HTTP 429 Too Many Requests`.
- **Fail-Closed Store Capacity**: Caps tracked client entries at 10,000. Under capacity pressure, only fully expired entries with 0 in-flight requests are pruned. Active cooldowns, in-flight reservations, and active failure histories are **never** evicted. If capacity remains full, new IPs are rejected with HTTP 429 while existing IPs continue using their established entries.
- **Client IP Extraction**: Uses direct socket connection metadata (`request.client.host`) and intentionally ignores untrusted `X-Forwarded-For` headers to prevent header spoofing bypasses. Missing client addresses map to a fail-closed shared bucket (`_unknown_client_`).

### 4.3 Workspace Sandboxing & Git Symlink Defenses
- **Subprocess Security**: All external commands (`git`, `semgrep`, `osv-scanner`, `gitleaks`) execute with explicit argument arrays, `shell=False`, controlled timeouts, isolated environment variables (`GIT_TERMINAL_PROMPT=0`), and explicit working directories.
- **Active Resource Bounding**: During Git cloning, disk space and file counts are actively polled every 500ms. If disk usage exceeds 500 MB or file count exceeds 10,000, the process tree is immediately killed (`kill_process_tree`) and the workspace is deleted.
- **Git Symlink & Protocol Protections**: Clones execute with `-c core.symlinks=false`, `-c protocol.file.allow=never`, and `--no-recurse-submodules`. This materializes symlinks as ordinary plain text files across all platforms, blocks local file protocol exploitation, and prevents submodule recursion.
- **Post-Clone Sanitization**: Workspaces undergo `purge_symlinks_from_workspace()` and `.git` hook removal prior to scanner invocation.
- **Important Sandboxing Limitation**: These controls prevent cloned files from referencing external host files or executing malicious Git hooks. However, scanner subprocesses run directly under the host operating system user and are **not** virtualized inside Linux cgroups, namespaces, or Docker containers. CPU and memory isolation relies on application-level process monitoring and timeouts.

### 4.4 Database & Background Processing Architecture
- **SQLite Concurrency & WAL**: The database connection runs with Write-Ahead Logging (`PRAGMA journal_mode=WAL`), foreign key enforcement (`PRAGMA foreign_keys=ON`), and a 5,000ms busy timeout (`PRAGMA busy_timeout=5000`) to minimize lock contention.
- **Sequential In-Process Scan Queue**: The `ScanQueueManager` operates a single worker thread pool (`max_workers=1`). Scans run sequentially, preventing concurrent SQLite write contention and CPU starvation.
- **Startup Crash Recovery**: When FastAPI initializes, `recover_abandoned_scans` scans the database and transitions any orphaned `queued` or `running` scans from previous server crashes into `failed` status with a sanitized diagnostic message.
- **Idempotent Migrations**: Lightweight SQLite schema migrations dynamically add missing columns (`findings.fingerprint`, `scans.scanner_name`, etc.) without dropping data or requiring third-party migration frameworks.

### 4.5 Perimeter Hardening & Middleware Stack
The ASGI middleware stack executes in a carefully verified sequence where `CORSMiddleware` is the outermost wrapper:
1. **`CORSMiddleware` (Outermost)**: Intercepts preflight `OPTIONS` requests and attaches CORS headers (`Access-Control-Allow-Origin: http://localhost:5173`) to all outgoing responses, including 413, 429, and 500 errors.
2. **`SecurityHeadersMiddleware`**: Pure ASGI middleware injecting baseline security headers:
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `Referrer-Policy: strict-origin-when-cross-origin`
   - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` on all API routes (interactive `/docs` and `/redoc` routes are excluded to preserve Swagger UI asset loading in development).
   - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (strictly emitted only when `hsts_enabled=True` and the connection scheme is genuine HTTPS; never emitted on HTTP or localhost).
3. **`RequestBodyLimitMiddleware`**: Pure ASGI middleware enforcing an upper bound of **1 MiB (1,048,576 bytes)**:
   - Evaluates `Content-Length`: rejects oversized declarations immediately with `HTTP 413 Payload Too Large` without reading bytes from the socket.
   - Evaluates chunked/streamed transfers: counts incoming bytes in real time without buffering; terminates the stream upon exceeding 1 MiB.
   - Rejects negative or non-integer `Content-Length` headers with `HTTP 400 Bad Request`.
   - Suppresses duplicate downstream responses.

### 4.6 Frontend Security Architecture
- **In-Memory JWT Access Tokens**: The React application maintains authentication state strictly in JavaScript memory (`currentAccessToken` in `client.js` and `AuthContext.jsx`). Tokens are never written to `localStorage`, `sessionStorage`, or cookies.
- **XSS Defense & Limitation**: In-memory storage guarantees that tokens cannot be exfiltrated from browser storage after a tab is closed. However, it does not prevent active-session memory access if arbitrary malicious JavaScript is executed within the active browser DOM.
- **Stale 401 Cascade Prevention**: The API client binds each outgoing request to the exact token attached to its `Authorization` header. On 401 Unauthorized responses, automatic logout only triggers if the request's token matches the currently active token, preventing expired responses from past sessions from logging out a newly authenticated session.

---

## 5. Risk Scoring & Deduplication Engine

### 5.1 Deduplication Fingerprinting
Findings are deduplicated using a deterministic SHA-256 fingerprint:
- **Code / Secret Findings**: Hashed from normalized POSIX file path, rule ID, start line, end line, and normalized code snippet.
- **Dependency Vulnerabilities**: Hashed from normalized lockfile path, vulnerability ID, package name, package version, and ecosystem.
- Findings matching an existing fingerprint within the same scan are consolidated, preventing identical alerts from cluttering reports.

### 5.2 Deterministic Risk Scoring
Risk scores are calculated using a bounded, explainable mathematical sum:
$$\text{Risk Score} = \min\left(100, \sum_{f \in \text{Unique Findings}} \text{Severity Weight}(f)\right)$$

| Severity | Weight | Rationale |
|---|---|---|
| **Critical** | 10 | Immediate remote code execution, critical CVE, or high-privilege credentials |
| **High** | 7 | Severe vulnerability or confirmed API secret |
| **Medium** | 4 | Moderate security flaw or missing hardening configuration |
| **Low** | 1 | Minor weakness or informational hygiene notice |
| **Info / Unknown** | 0 | Contextual data; unknown severities default conservatively to 0 |

The score is capped at 100. If total findings equal zero, the score is 0. Missing attributes or scanner failures never inflate scores artificially.

---

## 6. Operational Recommendations

1. **Demonstration Environment**: Execute the backend and frontend strictly on `localhost` / `127.0.0.1`.
2. **Reverse Proxy Production Deployment**: If deploying to public infrastructure:
   - Configure a reverse proxy (e.g., Nginx, Caddy, or AWS ALB) with a valid TLS certificate.
   - Pass client socket headers using Uvicorn's `--proxy-headers` and configure trusted proxy CIDRs via `--forwarded-allow-ips`.
   - Enable `HSTS_ENABLED=true` in `.env`.
3. **Queue & Limiter Scaling**: In a multi-worker production deployment, replace the in-memory scan queue and rate limiter with an external Redis broker to synchronize limits across worker processes.
