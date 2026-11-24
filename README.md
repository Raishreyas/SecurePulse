# SecurePulse

> **Intelligent DevSecOps Risk Analysis Platform** — A comprehensive security scanning dashboard that inspects public GitHub repositories for code vulnerabilities, dependency flaws, and exposed secrets, aggregates findings into a unified schema, and computes an explainable 0–100 risk score.

Built as a solo B.Tech Computer Science capstone project demonstrating production-grade software engineering, secure coding practices, and defensive architecture.

---

## Key Features

- **Multi-Scanner Orchestration**:
  - **Semgrep**: Static Application Security Testing (SAST) for source code vulnerabilities.
  - **OSV-Scanner**: Dependency vulnerability scanning across project lockfiles.
  - **Gitleaks**: High-entropy secret detection with automatic token redaction.
- **Unified Finding Schema & Deduplication**:
  - Normalizes heterogeneous scanner outputs into a common schema.
  - Generates deterministic SHA-256 fingerprints across file path, rule ID, coordinates, and dependency package identities to prevent duplicate records.
- **Explainable 0–100 Risk Scoring**:
  - Transparent, deterministic mathematical weighting: Critical (10), High (7), Medium (4), Low (1), Info (0).
  - Unrecognized or missing attributes default conservatively to 0; no black-box or unverified ML guesses.
- **Defensive Engineering & Sandboxing**:
  - Strict public GitHub HTTPS URL validation and normalization.
  - Active disk usage (500 MB) and file count (10,000 files) bounding during Git cloning.
  - Hardened Git configuration (`core.symlinks=false`, `protocol.file.allow=never`, `--no-recurse-submodules`) and post-clone symlink purging to prevent directory traversal.
  - Process-tree termination (`kill_process_tree`) preventing orphaned scanner workers.
- **Robust Authentication & Abuse Mitigation**:
  - Argon2id password hashing with constant-time dummy verification on non-existent users to eliminate timing-based username enumeration.
  - HS256 JWT access tokens with 30-minute expiry.
  - Single-user administrative provisioning CLI with no default credentials.
  - In-memory rate limiting (5 failures / 300s window) with atomic in-flight reservation accounting (max 2 concurrent requests/IP) and fail-closed store capacity.
- **Perimeter Hardening**:
  - Pure ASGI security headers middleware (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and API-scoped `Content-Security-Policy`).
  - Pure ASGI request-body limit middleware (1 MiB cap) enforcing `Content-Length` pre-checks and real-time chunked stream counting without buffering.
- **Modern Responsive Dashboard**:
  - Material UI (React + Vite) interface with authenticated session management, repository registration, real-time scan monitoring, severity filtering, search, and client-side JSON/CSV export.

---

## Tech Stack

| Component | Technology | Description |
|---|---|---|
| **Backend** | Python 3.11+, FastAPI, Pydantic v2 | High-performance asynchronous REST API (`/api/v1`) |
| **Database** | SQLite + SQLAlchemy ORM | Local relational storage with WAL mode and foreign-key enforcement |
| **Security Scanners** | Semgrep, OSV-Scanner, Gitleaks | External CLI subprocess adapters with bounded execution |
| **Frontend** | React 18, Vite, Material UI (MUI v5) | Single Page Application with in-memory token storage |
| **Testing** | pytest, pytest-asyncio, anyio, node:test | Comprehensive backend and frontend unit/integration test suites |

---

## Prerequisites

Before running SecurePulse, ensure the following tools are installed on your host system:

1. **Python 3.11+** (Tested on Python 3.11 and 3.14)
2. **Node.js 18+** & **npm** (Tested on Node.js 24)
3. **Git 2.37+** (Available on system `PATH`)
4. **Scanner Binaries** (Optional for UI demonstration, required for live vulnerability findings):
   - [Semgrep CLI](https://semgrep.dev/): `pip install semgrep` or standalone binary.
   - [OSV-Scanner](https://github.com/google/osv-scanner): Download binary and add to `PATH`.
   - [Gitleaks](https://github.com/gitleaks/gitleaks): Download binary and add to `PATH`.

*(Note: If a scanner CLI is not installed on the system PATH, SecurePulse safely marks its execution status as `UNAVAILABLE` rather than failing the scan pipeline).*

---

## Local Setup & Installation

### 1. Clone Repository & Setup Backend Environment

Open Windows PowerShell:

```powershell
# Navigate to the project root
cd D:\Shreyas\Projects\SecurePulse

# Create and activate Python virtual environment
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install backend dependencies
pip install -r requirements.txt
```

### 2. Backend Environment Configuration

Copy the example environment template to `.env`:

```powershell
# From the project root (or inside backend/)
Copy-Item ..\.env.example .env
```

Generate secure cryptographic keys using Python and update your `.env` file:

```powershell
python -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32))"
python -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_hex(32))"
```

Edit `backend/.env` and ensure the following variables are configured:

```ini
APP_ENV=development
SECRET_KEY=<your_generated_secret_key>
JWT_SECRET_KEY=<your_generated_jwt_secret_key>
DATABASE_URL=sqlite:///./securepulse.db

# Optional scanner paths (leave blank if installed on PATH)
SEMGREP_PATH=
OSV_SCANNER_PATH=
GITLEAKS_PATH=
```

*(Warning: Never commit `.env` to version control. Keep `.env` listed in `.gitignore` at all times).*

### 3. Provision Administrator Account

SecurePulse does not ship with default credentials or automatic user provisioning. Create an administrator account interactively via the CLI:

```powershell
# Ensure virtual environment is activated in backend/
python -m app.cli.create_admin
```

Follow the prompts to enter an admin username and a password (minimum 12 characters).

### 4. Setup Frontend

In a separate PowerShell terminal:

```powershell
cd D:\Shreyas\Projects\SecurePulse\frontend
npm install
```

---

## Running the Application

### 1. Start the Backend API Server

In your backend PowerShell terminal:

```powershell
cd D:\Shreyas\Projects\SecurePulse\backend
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

The API will be available at `http://127.0.0.1:8000`.
- Health endpoint: `http://127.0.0.1:8000/api/v1/health`
- Interactive API Docs (Development only): `http://127.0.0.1:8000/docs`

### 2. Start the Frontend Development Server

In your frontend PowerShell terminal:

```powershell
cd D:\Shreyas\Projects\SecurePulse\frontend
npm run dev
```

Open your browser at `http://localhost:5173`.

---

## User Guide: Demonstration Workflow

1. **Sign In**:
   - Access `http://localhost:5173`.
   - Enter the administrator credentials provisioned via the CLI.
2. **Register a Repository**:
   - On the **Repositories** tab, click **Register Repository**.
   - Enter a valid public GitHub URL (e.g., `https://github.com/octocat/Hello-World`).
   - Click **Register**. The repository will appear in the table.
3. **Trigger a Scan**:
   - Click **Scan Now** next to the registered repository.
   - The scan request is queued in the bounded background worker.
4. **Monitor Scan Lifecycle**:
   - Switch to the **Scans & History** tab.
   - Observe status progression: `queued` &rarr; `running` &rarr; `completed` (or `failed`).
5. **Inspect Findings & Risk Summary**:
   - Click on any completed scan to open the **Scan Summary**.
   - Review overall risk score, severity breakdown, and scanner statuses.
   - Explore individual findings in the **Findings Table** with severity filtering (Critical, High, Medium, Low, Info) and live text search.
6. **Export Reports**:
   - In the Scan Summary header, click **Export JSON** or **Export CSV** to download a sanitized client-side audit report.
7. **Sign Out & Abuse Testing**:
   - Click **Sign Out** in the top navigation bar.
   - Test rate limiting by entering 5 incorrect passwords consecutively; observe that the 6th attempt is rejected with `HTTP 429 Too Many Requests`.

---

## Running Automated Tests

```powershell
# 1. Run backend security middleware and API exposure tests
cd D:\Shreyas\Projects\SecurePulse\backend
.\.venv\Scripts\python.exe -m pytest tests/test_security_middleware.py tests/test_api_exposure.py -v

# 2. Run backend authentication and rate limiting tests
.\.venv\Scripts\python.exe -m pytest tests/test_rate_limiter.py tests/test_auth_api.py -v

# 3. Run full backend test suite (The backend test suite last had 507 passing tests)
.\.venv\Scripts\python.exe -m pytest -v

# 4. Run frontend unit tests (16 tests)
cd D:\Shreyas\Projects\SecurePulse\frontend
npm test
```

---

## Architecture & Security Boundaries

SecurePulse is engineered specifically for a single-node, local demonstration environment:

- **Local Demonstration Scope**: Designed and tested strictly for localhost execution (`127.0.0.1`). Not intended for direct public internet exposure without an authenticated reverse proxy (e.g., Nginx with TLS termination). For production-style deployment in a controlled private environment, see [DEPLOYMENT.md](DEPLOYMENT.md).
- **In-Memory JWT Access Tokens**: The frontend stores JWTs strictly in memory (`currentAccessToken`) and clears them on tab reload. While this completely eliminates token persistence across `localStorage`/`sessionStorage` (mitigating persistent token theft), it does not eliminate active-session XSS vulnerabilities if untrusted third-party scripts execute in the browser.
- **Filesystem Controls vs. OS Virtualization**: Git symlink protections (`core.symlinks=false`, `purge_symlinks_from_workspace`) and path normalization prevent cloned repositories from referencing files outside the workspace. However, scanner subprocesses run under the host user account and are **not** sandboxed via Linux cgroups, namespaces, or Docker containers.
- **In-Memory State Volatility**: Scan queue state and login rate-limiting counters reside in process memory; restarting the server clears active cooldowns and rate limits. Crash recovery (`recover_abandoned_scans`) automatically marks orphaned scans as failed on restart.
- **Machine Learning Scope**: As planned in the project specification, automated ML false-positive classification is deferred until trustworthy, labeled vulnerability training data is available. All current risk calculations are 100% deterministic and rule-based.

---

## Project Structure

```text
SecurePulse/
├── backend/
│   ├── app/
│   │   ├── api/v1/         # REST API routers (auth, repositories, scans, health)
│   │   ├── cli/            # Admin provisioning CLI (create_admin.py)
│   │   ├── core/           # Security, config, rate limiter, middleware
│   │   ├── db/             # SQLAlchemy engine, session, migrations
│   │   ├── models/         # SQLAlchemy ORM models (User, Repo, Scan, Finding)
│   │   ├── scanners/       # Semgrep, OSV-Scanner, Gitleaks adapters & parsers
│   │   ├── schemas/        # Pydantic schemas and DTOs
│   │   └── services/       # Scan queue, snapshot, workspace, risk scoring
│   ├── tests/              # Backend test suites (last historically confirmed: 507 passing tests)
│   └── requirements.txt    # Pinned Python dependencies
├── frontend/
│   ├── src/
│   │   ├── api/            # Centralized API client (client.js)
│   │   ├── auth/           # AuthContext and useAuth hook
│   │   ├── components/     # UI components (Login, Repositories, Scans, Findings)
│   │   └── utils/          # Export utilities (exportUtils.js)
│   └── package.json        # Frontend scripts and dependencies
├── docs/                   # Architecture, specifications, roadmap
├── DEPLOYMENT.md           # Controlled private deployment guide & operational runbook
├── AGENTS.md               # AI development rules and guidelines
└── PROJECT_STATE.md        # Current project state and test checkpoint
```

---

## License

This project is developed for educational and academic demonstration purposes as part of a B.Tech Computer Science degree.
