# SecurePulse — Demonstration Setup & Scanner Readiness Guide

This guide provides practical, step-by-step instructions for preparing, verifying, and executing a reliable local B.Tech capstone demonstration of SecurePulse.

---

## 1. Environment Prerequisites

Ensure the following runtimes and tools are installed and accessible on your host system:

- **Python**: Version 3.11 or higher (verified on Python 3.11 and 3.14).
- **Node.js**: Version 18 or higher (verified on Node.js 24) with `npm`.
- **Git**: Version 2.37 or higher (must be on system `PATH`).
- **Operating System**: Windows 10/11 with PowerShell (or POSIX-compatible terminal).

---

## 2. Environment Configuration (`.env`)

The backend requires a configured `.env` file in `backend/.env`.

### Step 1: Copy Template
From the project root:
```powershell
Copy-Item .env.example backend\.env
```

### Step 2: Generate Cryptographic Secrets
Generate secure 32-byte hexadecimal strings for `SECRET_KEY` and `JWT_SECRET_KEY`:
```powershell
python -c "import secrets; print('SECRET_KEY=' + secrets.token_hex(32))"
python -c "import secrets; print('JWT_SECRET_KEY=' + secrets.token_hex(32))"
```

### Step 3: Populate `backend/.env`
Open `backend/.env` in an editor and set:
```ini
APP_ENV=development
SECRET_KEY=<generated_secret_key>
JWT_SECRET_KEY=<generated_jwt_secret_key>
DATABASE_URL=sqlite:///./securepulse.db

# Scanner binary overrides (leave empty if binaries are on system PATH)
SEMGREP_PATH=
OSV_SCANNER_PATH=
GITLEAKS_PATH=
```

> [!CAUTION]
> **Credential Privacy Warning**: Never display the contents of `.env` on a projector, screen share, or visible presentation window. Avoid running commands such as `Get-Content .env`, `cat .env`, or `type .env` during the demonstration.

---

## 3. Administrator Account Provisioning

SecurePulse does not ship with default credentials or automatic account creation. An administrator account must be provisioned interactively via the CLI before starting the web servers:

```powershell
cd D:\Shreyas\Projects\SecurePulse\backend
.\.venv\Scripts\Activate.ps1
python -m app.cli.create_admin
```

- **Username**: 1 to 64 characters (e.g., `admin`).
- **Password**: Minimum 12 characters (e.g., `SecurePulse2026!`).
- Passwords are encrypted with Argon2id; zero plaintext credentials or hashes are logged.

---

## 4. Scanner Readiness & Verification

SecurePulse coordinates three external scanner CLIs via bounded subprocess execution (`shell=False`). 

### Verify Scanner Installation
Run the following PowerShell commands to verify which scanners are available on your system `PATH`:

```powershell
# Check Semgrep (SAST)
Get-Command semgrep -ErrorAction SilentlyContinue
semgrep --version

# Check OSV-Scanner (Dependencies)
Get-Command osv-scanner -ErrorAction SilentlyContinue
osv-scanner --version

# Check Gitleaks (Secrets)
Get-Command gitleaks -ErrorAction SilentlyContinue
gitleaks version
```

### Scanner Availability Dynamics
- **All Three Installed**: The scan pipeline executes Semgrep, OSV-Scanner, and Gitleaks, achieving complete multi-vector scanning with `scanner_status = "success"`.
- **Partially Installed (Recommended Minimum)**: If at least one scanner is available (e.g., Semgrep only), the scan completes with `scanner_status = "partial_failure"`. Available scanners record findings and compute a risk score, while missing scanners are honestly reported as `UNAVAILABLE` in the summary UI.
- **None Installed**: If no scanner binaries are found on the host, the scan transitions to `FAILED` with diagnostic notice `"All scanners failed: semgrep: unavailable; osv-scanner: unavailable; gitleaks: unavailable"`.

### Installing Missing Scanners
If a scanner binary is missing:
1. **Semgrep**:
   ```powershell
   pip install semgrep
   ```
2. **OSV-Scanner**:
   - Download the precompiled binary from [OSV-Scanner Releases](https://github.com/google/osv-scanner/releases).
   - Place `osv-scanner.exe` in a directory on your `PATH`, or set `OSV_SCANNER_PATH=C:\path\to\osv-scanner.exe` in `backend/.env`.
3. **Gitleaks**:
   - Download the precompiled binary from [Gitleaks Releases](https://github.com/gitleaks/gitleaks/releases).
   - Place `gitleaks.exe` in a directory on your `PATH`, or set `GITLEAKS_PATH=C:\path\to\gitleaks.exe` in `backend/.env`.

---

## 5. Starting the Servers for Demonstration

Run the application strictly on **`127.0.0.1`** (localhost) for the local demonstration.

### Terminal 1 — Backend API
```powershell
cd D:\Shreyas\Projects\SecurePulse\backend
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
- API Base: `http://127.0.0.1:8000/api/v1`
- Health check: `http://127.0.0.1:8000/api/v1/health`
- Swagger Docs (Development only): `http://127.0.0.1:8000/docs`

### Terminal 2 — Frontend UI
```powershell
cd D:\Shreyas\Projects\SecurePulse\frontend
npm run dev
```
- Open browser at `http://localhost:5173`.

---

## 6. Repository Demonstration Guidelines

When demonstrating repository registration and scanning:

### Repository Resource Safety Bounds
SecurePulse strictly monitors and bounds repository snapshot retrieval:
- **Maximum Clone Size**: **50 MB** (`MAX_WORKSPACE_BYTES = 50 * 1024 * 1024`).
- **Maximum File Count**: **5,000 files** (`MAX_WORKSPACE_FILES = 5000`).
- **Clone Timeout**: **45 seconds**.
- **Symlink Disabling**: `-c core.symlinks=false`, `-c protocol.file.allow=never`, `--no-recurse-submodules`.

> [!WARNING]
> Select small, fast-cloning public GitHub repositories ($< 50\text{ MB}$ and $< 5,000$ files). Clones that exceed these bounds or take longer than 45 seconds will be automatically aborted and deleted by the workspace protection service.

### Recommended Demo Profiles
1. **Clean Profile**:
   - Candidate: `https://github.com/octocat/Hello-World`
   - Purpose: Demonstrates repository registration, Git commit SHA capture, clean scan execution, and a low/zero risk score.
2. **Vulnerable Profile**:
   - Candidate: A controlled student demonstration repository containing detectable code issues (e.g., command injection patterns) and outdated dependency manifests (e.g., `requirements.txt` with vulnerable package versions), with **no real credentials**.
   - Purpose: Demonstrates Semgrep / OSV-Scanner findings, severity breakdown chips, and explainable 0–100 risk scoring.
3. **Multi-Finding Profile**:
   - Candidate: A repository combining synthetic test tokens (e.g., dummy AWS test keys `AKIAIOSFODNN7EXAMPLE`) and dependencies.
   - Purpose: Demonstrates Gitleaks automatic token redaction (`[REDACTED SECRET MATCH]`), SHA-256 fingerprint deduplication, and JSON/CSV report export.

*(Note: Live candidate repositories must be scanned during the demonstration to evaluate findings; never assume a repository has zero findings without an actual verified scan).*

