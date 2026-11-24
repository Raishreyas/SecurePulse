# SecurePulse — Production Deployment Guide (Controlled Private Environment)

This document provides technical instructions for deploying SecurePulse in a **controlled private environment** (such as a dedicated lab server, an internal virtual machine, or an on-premises network accessible via VPN).

SecurePulse is engineered for high defense-in-depth within a single-node architecture. It is **not designed for direct, untrusted public internet multi-tenant deployment** without additional infrastructure layers (such as container sandboxing, distributed task brokers, and relational database servers).

---

## 1. Deployment Architecture

```text
+------------------------------------------------------------------------+
|                        Controlled Private Network                      |
|                                                                        |
|   +---------------------------+      +-----------------------------+   |
|   |   Administrator Browser   |      |    Reverse Proxy (Nginx)    |   |
|   |   (React SPA, in-memory)  | ---- |  - HTTPS Termination (443)  |   |
|   +---------------------------+      |  - Static Asset Delivery    |   |
|                                      |  - Header Normalization     |   |
|                                      +--------------+--------------+   |
|                                                     | Loopback /       |
|                                                     | Private          |
|                                                     v                  |
|                                      +-----------------------------+   |
|                                      |    FastAPI / ASGI Backend   |   |
|                                      |    (Uvicorn --workers 1)    |   |
|                                      |    - Router Auth Guards     |   |
|                                      |    - Security Headers (HSTS)|   |
|                                      |    - In-Memory Rate Limiter |   |
|                                      +--------------+--------------+   |
|                                                     |                  |
|                        +----------------------------+---------------+  |
|                        |                                            |  |
|                        v                                            v  |
|         +-----------------------------+           +------------------+ |
|         |   In-Process Scan Worker    |           | SQLite Database  | |
|         |   - ThreadPoolExecutor(w=1) |           | - WAL Mode       | |
|         |   - Semgrep, OSV, Gitleaks  |           | - securepulse.db | |
|         |   - Subprocess Isolation    |           |   (file-backed)  | |
|         +-----------------------------+           +------------------+ |
+------------------------------------------------------------------------+
```

### Component Model
- **Frontend**: Single Page Application (SPA) built with React 18, Vite, and Material UI. Served as pre-compiled static assets by the reverse proxy.
- **Backend API**: FastAPI asynchronous REST API running on Python 3.11+ via Uvicorn.
- **Database**: SQLite 3 with Write-Ahead Logging (`WAL` mode) and foreign keys enabled.
- **Vulnerability Scanners**: External command-line utilities (Semgrep, OSV-Scanner, Gitleaks) installed directly on the host system and invoked as bounded subprocesses.
- **Scan Queue**: Single-worker in-process thread pool (`max_workers=1`) with an in-memory queue (`max_pending=5`).
- **Persistent Storage**: Requires persistent host filesystem storage for the database file (`securepulse.db`, `securepulse.db-wal`, `securepulse.db-shm`). Temporary repository checkout workspaces are allocated under the operating system temporary directory (`/tmp/securepulse_scans` on Linux or `%TEMP%\securepulse_scans` on Windows), not in a project-relative directory.

---

## 2. Uvicorn Startup Requirements

SecurePulse requires Uvicorn to run as a **single worker process** from the `backend` directory:

**Linux / macOS:**
```bash
cd backend
source .venv/bin/activate

python -m uvicorn app.main:app \
    --host 127.0.0.1 \
    --port 8000 \
    --workers 1 \
    --proxy-headers \
    --forwarded-allow-ips "127.0.0.1,::1"
```

**Windows PowerShell:**
```powershell
cd backend
.\.venv\Scripts\Activate.ps1

python -m uvicorn app.main:app `
    --host 127.0.0.1 `
    --port 8000 `
    --workers 1 `
    --proxy-headers `
    --forwarded-allow-ips "127.0.0.1,::1"
```

### Critical Concurrency Rule: `--workers 1`
The backend must run with **exactly one worker process** (`--workers 1`). SecurePulse uses an in-process thread pool and in-memory queue to enforce sequential scan execution and protect system resources. Running multiple workers (`--workers > 1`) will instantiate multiple independent queues, causing concurrent scans that bypass concurrency limits and trigger SQLite database write contention (`database is locked`).

### Reverse Proxy Header Handling
SecurePulse backend uses Uvicorn 0.32.1, which includes native `ProxyHeadersMiddleware`:
1. **Client IP Resolution**: When a connection arrives from an address listed in `--forwarded-allow-ips`, Uvicorn inspects `X-Forwarded-For` from right to left, extracts the real client IP, and assigns it to ASGI `scope["client"]`. Consequently, `request.client.host` in FastAPI and `LoginRateLimiter` receives the genuine client IP rather than the proxy's IP.
2. **Scheme Normalization**: Uvicorn inspects `X-Forwarded-Proto` from trusted proxies and updates `scope["scheme"]` to `"https"`. This ensures that FastAPI's `SecurityHeadersMiddleware` correctly detects secure connections and attaches HSTS headers when `HSTS_ENABLED=True`.
3. **Default Behavior**: When no override is set, Uvicorn 0.32.1 trusts only loopback addresses (`127.0.0.1,::1`). This works out-of-the-box when Nginx and Uvicorn are co-located on the same physical or virtual host.
4. **Remote or Containerized Proxies**: If the reverse proxy connects from another network interface or container (e.g., Docker network `172.18.0.0/16` or dedicated proxy VM `10.0.10.5`), specify the proxy's exact IP or CIDR range:
   ```bash
   --forwarded-allow-ips "10.0.10.5"
   # or via environment variable:
   export FORWARDED_ALLOW_IPS="10.0.10.5"
   ```
5. **Security Warning**: **Never** set `--forwarded-allow-ips "*"` on an interface accessible to untrusted networks. Doing so allows arbitrary clients to spoof `X-Forwarded-For` headers, bypassing IP-based login rate limiting.

---

## 3. Reverse Proxy & HTTPS Configuration

The application must be deployed behind a reverse proxy (e.g., Nginx) that terminates TLS and forwards requests to the local Uvicorn instance.

### Illustrative Nginx Configuration (`/etc/nginx/sites-available/securepulse.conf`)

> [!IMPORTANT]
> The following configuration is an illustrative reference. Adjust file paths, server names, and SSL certificates to match your local operating system and infrastructure.

```nginx
# Upstream definition for Uvicorn single-worker process
upstream securepulse_backend {
    server 127.0.0.1:8000;
    keepalive 32;
}

# Redirect all HTTP traffic to HTTPS
server {
    listen 80;
    listen [::]:80;
    server_name securepulse.internal.example.com;
    return 301 https://$host$request_uri;
}

# Primary HTTPS Server
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name securepulse.internal.example.com;

    # TLS Certificates (Use internal PKI, Let's Encrypt, or corporate certs)
    ssl_certificate /etc/ssl/certs/securepulse.crt;
    ssl_certificate_key /etc/ssl/private/securepulse.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;

    # Client body limit aligned with backend 1 MiB limit
    client_max_body_size 1M;

    # Static Frontend Hosting (React SPA)
    root /var/www/securepulse/frontend/dist;
    index index.html;

    # SPA client-side routing fallback
    location / {
        try_files $uri $uri/ /index.html;
    }

    # API Proxy Routing
    location /api/v1/ {
        proxy_pass http://securepulse_backend;
        proxy_http_version 1.1;

        # Standard Forwarded Headers
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Connection handling
        proxy_set_header Connection "";
        proxy_read_timeout 180s;
        proxy_connect_timeout 10s;
    }
}
```

### HSTS Considerations
Set `HSTS_ENABLED=True` in the backend `.env` only after verifying that:
1. HTTPS is fully configured and functional on the reverse proxy.
2. The reverse proxy correctly passes `X-Forwarded-Proto: https`.
3. Uvicorn is invoked with `--forwarded-allow-ips` covering the proxy's IP address.

---

## 4. Environment Configuration & Secrets Management

Production settings are managed through `backend/.env`.

### Production `.env` Template
```ini
# Environment Mode (Enforces strict secret validation and disables /docs)
APP_ENV=production

# Cryptographic Keys (Must be >= 32 characters, randomly generated, unique)
# Generate via: python -c "import secrets; print(secrets.token_hex(32))"
SECRET_KEY=PLACEHOLDER_GENERATE_WITH_SECRETS_TOKEN_HEX_32
JWT_SECRET_KEY=PLACEHOLDER_GENERATE_WITH_SECRETS_TOKEN_HEX_32
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30

# Database Persistence
DATABASE_URL=sqlite:///./securepulse.db

# Scanner Executable Paths (Leave blank if present on system PATH)
SEMGREP_PATH=/usr/local/bin/semgrep
OSV_SCANNER_PATH=/usr/local/bin/osv-scanner
GITLEAKS_PATH=/usr/local/bin/gitleaks
SEMGREP_CONFIG=p/default

# Queue & Request Controls
MAX_PENDING_SCANS=5
MAX_REQUEST_BODY_BYTES=1048576

# Perimeter Security & CORS
HSTS_ENABLED=True
HSTS_MAX_AGE_SECONDS=31536000
CORS_ORIGINS=["https://securepulse.internal.example.com"]

# Optional: GitHub personal access token (increases rate limit from 60 to 5,000 req/hr)
GITHUB_TOKEN=
```

### Secrets Rules
- **Restrict File Permissions**: Run `chmod 600 backend/.env` so only the service user can read it.
- **Never Commit Secrets**: Ensure `.env` is listed in `.gitignore`.
- **Frontend Isolation**: Never add backend secrets (`SECRET_KEY`, `JWT_SECRET_KEY`, database credentials) to the frontend `.env` or `VITE_` variables. Frontend builds compile environment variables directly into public JavaScript bundles.

---

## 5. Administrator Provisioning

SecurePulse does not provide default administrative credentials or automatic account provisioning.

### Provisioning Procedure
Run the interactive CLI utility from the `backend/` directory using the activated Python virtual environment:

```bash
cd backend
source .venv/bin/activate    # On Windows: .\.venv\Scripts\Activate.ps1
python -m app.cli.create_admin
```

Follow the prompts:
```text
Admin username: admin_secops
Admin password (min 12 chars): ************
Confirm password: ************
Success: Administrator 'admin_secops' created successfully.
```

### Security Rules
- Passwords must be at least 12 characters long.
- Argon2id hashes are generated with standard memory cost ($64\text{ MiB}$) and time cost ($3$ iterations).
- Store administrative credentials in a secure organizational password manager.

---

## 6. Database Durability & Safe Backup Procedure

### SQLite WAL Mode Architecture
SecurePulse runs SQLite with Write-Ahead Logging (`PRAGMA journal_mode=WAL;`) and a busy timeout of 5,000 ms (`PRAGMA busy_timeout=5000;`). WAL mode enables non-blocking concurrent readers while a write is underway.

### Single-Instance Constraint
SQLite is a local, process-attached database library. It **cannot** support distributed clustering, network filesystem shares (e.g., NFS, SMB/CIFS), or multiple backend hosts accessing the same `.db` file concurrently without risk of lock corruption.

### Why Direct File Copying is Unsafe
In WAL mode, recent database modifications are held in `securepulse.db-wal` before being checkpointed back to `securepulse.db`. Simply running `cp securepulse.db backup.db` while the application is active can capture an incomplete or corrupt snapshot.

### Recommended Online Backup Procedure
Use SQLite's atomic online backup command via the CLI or Python:

```bash
# Atomic online backup using sqlite3 CLI:
sqlite3 /path/to/backend/securepulse.db ".backup '/path/to/backups/securepulse_backup_$(date +%Y%m%d_%H%M%S).db'"
```

Alternatively, use an automated cron job:
```cron
# Daily backup at 02:00 AM
0 2 * * * sqlite3 /var/www/securepulse/backend/securepulse.db ".backup '/var/backups/securepulse/securepulse_$(date +\%F).db'"
```

### Backup Verification
Periodically verify backup integrity by testing file readability and schema integrity:
```bash
sqlite3 /var/backups/securepulse/securepulse_test.db "PRAGMA integrity_check;"
```

---

## 7. Scanner Runtime & Execution Boundaries

### Required Scanner Binaries
Verify that all three scanner binaries are installed on the host system:

```bash
semgrep --version       # Expected >= 1.0.0
osv-scanner --version   # Expected >= 1.7.0
gitleaks version        # Expected >= 8.18.0
```

### Built-in Safeguards
- **Subprocess Isolation**: Executed using explicit argument lists with `shell=False`.
- **Environment Isolation & Variable Allowlists**: Scanner subprocesses do not inherit the full parent process environment, ensuring application secrets (`SECRET_KEY`, `JWT_SECRET_KEY`, database paths, and `GITHUB_TOKEN`) are never leaked. Environments are constructed explicitly:
  - *Shared Base Variables*: All three adapters (`semgrep.py`, `osv.py`, `gitleaks.py`) initialize `PATH`, `SYSTEMROOT` (required on Windows for OS runtime DLL discovery), and `PYTHONIOENCODING="utf-8"`.
  - *Scanner-Specific Variable*: Semgrep alone includes `SEMGREP_USER_AGENT_APPEND="SecurePulse"`.
  - *Shared Forwarded Variables*: All three adapters inspect the parent environment and forward user/profile/temporary locations (`LOCALAPPDATA`, `APPDATA`, `USERPROFILE`, `TEMP`, `TMP`, `HOMEDRIVE`, `HOMEPATH`) to enable internal tool caching without broadening filesystem exposure.
  - *Corporate/Campus Proxy Settings*: All three adapters forward `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` (supporting both uppercase and lowercase environment variants) to permit outbound scanning through corporate or university network proxies when configured.
- **Subprocess Timeouts & Error Cleanup**: Every scanner subprocess is governed by a 120-second timeout. If a scanner exceeds this duration or encounters an unhandled execution exception, `kill_process_tree` is immediately invoked to recursively terminate the scanner process and all spawned child processes.
- **Repository Sandbox Guardrails**:
  - Cloned repositories are strictly limited to 50 MB and 5,000 files.
  - Git cloning enforces `core.symlinks=false` and `--no-recurse-submodules`.
  - Workspace post-clone processing forcibly purges `.git/hooks` and any lingering filesystem symlinks.

### Current Isolation & Shutdown Limitations
- **No OS-Level Containerization**: Scanner subprocesses run directly under the operating system user account of the Uvicorn process.
- **No Resource Ceilings**: SecurePulse enforces wall-clock timeouts, but does not enforce OS cgroup memory or CPU quotas on subprocesses. A pathologically complex repository could consume high RAM during Semgrep AST generation.
- **Application Shutdown vs. Subprocess Termination**:
  - During server shutdown (`scan_queue.shutdown(wait=False)` in `app.main`), the scan queue stops accepting new requests and cancels unstarted tasks (`cancel_futures=True`). However, `wait=False` does **not** forcefully terminate actively running worker threads or active scanner subprocesses.
  - Application shutdown does not explicitly terminate active scanner subprocesses. Do not assume that terminating the FastAPI parent process automatically terminates its child processes, particularly on Windows where orphaned child processes can persist independently. While scanner timeout handling normally terminates the process tree while the application is running, server shutdown does not guarantee that this timeout cleanup will complete. Administrators should avoid stopping the service during active scans.
  - Upon subsequent application startup, `recover_abandoned_scans(db)` inspects the database and automatically marks any scans left in `queued` or `running` state as `failed`, ensuring database consistency is restored without orphan locks.
  - *Operational Guidance*: Administrators should verify that no scans are actively running before gracefully stopping the SecurePulse service.
- **Recommendation**: For heightened isolation and hard resource limits, run the backend within a dedicated virtual machine or container with explicit resource caps (`--memory=2g --cpus=2`).

---

## 8. Frontend Deployment

### Production Asset Build
To compile the React SPA for production:

**Linux / macOS:**
```bash
cd frontend
npm ci
VITE_API_BASE_URL=/api/v1 npm run build
```

**Windows PowerShell:**
```powershell
cd frontend
npm ci
$env:VITE_API_BASE_URL = "/api/v1"
npm run build
```

This produces optimized, minified static files in `frontend/dist/`.

### Configuration Details
1. **API Base URL**: `import.meta.env.VITE_API_BASE_URL` is baked into static assets at build time. If omitted, the frontend implementation defaults to `http://localhost:8000/api/v1`. For same-origin reverse-proxy deployment, explicitly set `VITE_API_BASE_URL=/api/v1` during the build step so that client API requests route cleanly through the reverse proxy.
2. **Same-Origin Deployment**: Deploying frontend static files and backend API on the same domain (e.g., `https://securepulse.internal.example.com` for UI and `/api/v1/` for API) eliminates CORS preflight overhead and prevents API exposure issues.
3. **Session Behavior**: For security, JWT access tokens are retained exclusively in React component memory. Refreshing the browser tab clears the token and requires the administrator to log in again.

---

## 9. Pre-Deployment Operational Checklist

Verify each item before releasing the platform for operational use:

- [ ] **Environment Isolation**: Service runs under a dedicated, unprivileged system user.
- [ ] **Secrets Configured**: `SECRET_KEY` and `JWT_SECRET_KEY` are cryptographically random ($\ge 32$ bytes) and `.env` has permissions `600`.
- [ ] **Environment Mode**: `APP_ENV=production` is set; interactive `/docs` and `/redoc` are confirmed disabled.
- [ ] **Single Worker**: Uvicorn is configured with `--workers 1`.
- [ ] **Proxy Headers**: `--forwarded-allow-ips` is restricted to the exact reverse proxy IP or CIDR.
- [ ] **HTTPS Enforced**: Reverse proxy terminates TLS with strong ciphers; `HSTS_ENABLED=True` is verified.
- [ ] **CORS Restricted**: `CORS_ORIGINS` contains only the explicit internal URL of the application.
- [ ] **Admin Provisioned**: Administrator account is created via CLI; no default accounts exist.
- [ ] **Scanners Available**: `semgrep`, `osv-scanner`, and `gitleaks` are present on system `PATH` and return versions.
- [ ] **Database Persistence**: `securepulse.db` resides on persistent, non-volatile local storage.
- [ ] **Backups Scheduled**: Automated online backup script is active and tested with `PRAGMA integrity_check;`.
- [ ] **Health Check**: `/api/v1/health` returns `{"status": "ok"}` through the reverse proxy.

---

## 10. Explicit Architectural Boundaries

The current architecture is intentionally bounded for single-node private environments. It is **not** designed for:

1. **Multiple Uvicorn Workers**: Do not scale Uvicorn processes with `--workers > 1`.
2. **Horizontal Backend Replicas**: Multiple backend nodes cannot share the in-memory scan queue or the SQLite database.
3. **Public Multi-Tenant Scanning**: Direct exposure to untrusted public internet users requires hypervisor/container sandboxing for scanner execution and distributed task queues (e.g., Celery / Redis).
4. **Network-Attached Storage for DB**: Do not host `securepulse.db` on NFS, SMB, or CIFS shares.

