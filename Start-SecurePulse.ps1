<#
.SYNOPSIS
    One-click local startup script for SecurePulse (FastAPI backend + Vite React frontend).

.DESCRIPTION
    Resolves the project root relative to this script, validates prerequisites
    (backend .venv, backend .env, frontend node_modules, and npm), checks that
    ports 8000 and 5173 are free without terminating existing processes, launches
    the backend and frontend in separate PowerShell windows, waits for both
    services to report ready, and opens http://localhost:5173 in the default browser.
#>

[CmdletBinding()]
param(
    [int]$TimeoutSeconds = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ── 1. Resolve Project Root & Key Paths ──────────────────────────────────────
$ScriptDir = if ($PSScriptRoot) {
    $PSScriptRoot
} else {
    Split-Path -Parent $MyInvocation.MyCommand.Path
}

$ProjectRoot   = (Resolve-Path -LiteralPath $ScriptDir).Path
$BackendDir    = Join-Path $ProjectRoot 'backend'
$FrontendDir   = Join-Path $ProjectRoot 'frontend'
$BackendVenv   = Join-Path $BackendDir '.venv'
$BackendPython = Join-Path $BackendVenv 'Scripts\python.exe'
$BackendEnv    = Join-Path $BackendDir '.env'
$FrontendPkg   = Join-Path $FrontendDir 'package.json'
$FrontendMods  = Join-Path $FrontendDir 'node_modules'

$BackendPort   = 8000
$FrontendPort  = 5173
$BackendHealth = "http://127.0.0.1:$BackendPort/api/v1/health"
$FrontendUrl   = "http://localhost:$FrontendPort"

Write-Host ''
Write-Host 'SecurePulse Local Launcher' -ForegroundColor Cyan
Write-Host "Project root : $ProjectRoot" -ForegroundColor DarkGray
Write-Host ''

# ── 2. Helper Functions ──────────────────────────────────────────────────────
function Test-PortInUse {
    param([Parameter(Mandatory)][int]$Port)

    # Prefer Get-NetTCPConnection when available on Windows
    if (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        $listeners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        if ($listeners) {
            return $true
        }
    }

    # Fallback TCP connect probe (IPv4 loopback + localhost)
    foreach ($targetHost in @('127.0.0.1', '::1')) {
        $client = $null
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $async = $client.BeginConnect($targetHost, $Port, $null, $null)
            if ($async.AsyncWaitHandle.WaitOne(250, $false)) {
                $client.EndConnect($async)
                return $true
            }
        } catch {
            # Port not listening on this address
        } finally {
            if ($client) { $client.Dispose() }
        }
    }
    return $false
}

function Wait-ServiceReady {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][System.Diagnostics.Process]$Process,
        [int]$MaxWaitSeconds = 30,
        [switch]$ExpectJsonHealth
    )

    $deadline = (Get-Date).AddSeconds($MaxWaitSeconds)
    Write-Host "Waiting for $Name ($Url)..." -ForegroundColor Gray

    while ((Get-Date) -lt $deadline) {
        if ($Process.HasExited) {
            Write-Host "[ERROR] $Name window exited prematurely (exit code $($Process.ExitCode))." -ForegroundColor Red
            return $false
        }

        try {
            if ($ExpectJsonHealth) {
                $resp = Invoke-RestMethod -Uri $Url -Method Get -TimeoutSec 2 -ErrorAction Stop
                if ($resp -and $resp.status -eq 'ok') {
                    Write-Host "[OK] $Name is ready (v$($resp.version))." -ForegroundColor Green
                    return $true
                }
            } else {
                $resp = Invoke-WebRequest -Uri $Url -Method Get -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
                if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 400) {
                    Write-Host "[OK] $Name is ready." -ForegroundColor Green
                    return $true
                }
            }
        } catch {
            # Service still starting up
        }

        Start-Sleep -Seconds 1
    }

    Write-Host "[ERROR] Timed out after ${MaxWaitSeconds}s waiting for $Name." -ForegroundColor Red
    return $false
}

# ── 3. Validate Prerequisites (Never Install or Modify Anything) ─────────────
$MissingItems = New-Object System.Collections.Generic.List[string]

if (-not (Test-Path -LiteralPath $BackendDir -PathType Container)) {
    $MissingItems.Add("Backend directory not found: $BackendDir")
}
if (-not (Test-Path -LiteralPath $BackendPython -PathType Leaf)) {
    $MissingItems.Add("Backend virtual environment Python not found: $BackendPython (create venv in backend\.venv and install requirements.txt)")
}
if (-not (Test-Path -LiteralPath $BackendEnv -PathType Leaf)) {
    $MissingItems.Add("Backend .env file not found: $BackendEnv (copy .env.example to backend\.env and configure JWT_SECRET_KEY / SECRET_KEY)")
}
if (-not (Test-Path -LiteralPath $FrontendDir -PathType Container)) {
    $MissingItems.Add("Frontend directory not found: $FrontendDir")
}
if (-not (Test-Path -LiteralPath $FrontendPkg -PathType Leaf)) {
    $MissingItems.Add("Frontend package.json not found: $FrontendPkg")
}
if (-not (Test-Path -LiteralPath $FrontendMods -PathType Container)) {
    $MissingItems.Add("Frontend dependencies not installed: $FrontendMods missing (run 'npm install' inside frontend\)")
}
if (-not (Get-Command -Name npm -ErrorAction SilentlyContinue)) {
    $MissingItems.Add("Node.js / npm was not found on PATH.")
}

if ($MissingItems.Count -gt 0) {
    Write-Host '[ERROR] Cannot start SecurePulse because required prerequisites are missing:' -ForegroundColor Red
    foreach ($item in $MissingItems) {
        Write-Host "  - $item" -ForegroundColor Yellow
    }
    Write-Host ''
    exit 1
}

Write-Host '[OK] Prerequisites verified.' -ForegroundColor Green

# ── 4. Check Port Availability (Never Kill Existing Processes) ───────────────
$PortConflicts = New-Object System.Collections.Generic.List[string]

if (Test-PortInUse -Port $BackendPort) {
    $PortConflicts.Add("Port $BackendPort (backend API) is already in use.")
}
if (Test-PortInUse -Port $FrontendPort) {
    $PortConflicts.Add("Port $FrontendPort (frontend Vite server) is already in use.")
}

if ($PortConflicts.Count -gt 0) {
    Write-Host '[ERROR] Port conflict detected. Existing processes were NOT terminated:' -ForegroundColor Red
    foreach ($conflict in $PortConflicts) {
        Write-Host "  - $conflict" -ForegroundColor Yellow
    }
    Write-Host 'Stop the existing service(s) manually or free the port(s), then run Start-SecurePulse.ps1 again.' -ForegroundColor Gray
    Write-Host ''
    exit 1
}

Write-Host "[OK] Ports $BackendPort and $FrontendPort are available." -ForegroundColor Green

# ── 5. Launch Backend & Frontend in Separate PowerShell Windows ──────────────
$EscapedPython = $BackendPython.Replace("'", "''")
$BackendCommand = "`$Host.UI.RawUI.WindowTitle = 'SecurePulse Backend (127.0.0.1:$BackendPort)'; & '$EscapedPython' -m uvicorn app.main:app --host 127.0.0.1 --port $BackendPort --reload"
$FrontendCommand = "`$Host.UI.RawUI.WindowTitle = 'SecurePulse Frontend (localhost:$FrontendPort)'; npm run dev"

Write-Host 'Starting FastAPI backend window...' -ForegroundColor Cyan
$BackendProc = Start-Process -FilePath 'powershell.exe' `
    -WorkingDirectory $BackendDir `
    -ArgumentList @('-NoExit', '-Command', $BackendCommand) `
    -PassThru

Write-Host 'Starting Vite frontend window...' -ForegroundColor Cyan
$FrontendProc = Start-Process -FilePath 'powershell.exe' `
    -WorkingDirectory $FrontendDir `
    -ArgumentList @('-NoExit', '-Command', $FrontendCommand) `
    -PassThru

# ── 6. Wait for Service Readiness ────────────────────────────────────────────
$BackendReady = Wait-ServiceReady -Name 'Backend API' -Url $BackendHealth -Process $BackendProc -MaxWaitSeconds $TimeoutSeconds -ExpectJsonHealth
$FrontendReady = Wait-ServiceReady -Name 'Frontend Dev Server' -Url $FrontendUrl -Process $FrontendProc -MaxWaitSeconds $TimeoutSeconds

if (-not ($BackendReady -and $FrontendReady)) {
    Write-Host ''
    Write-Host '[WARNING] One or more services did not become ready within the timeout.' -ForegroundColor Yellow
    Write-Host 'Check the opened backend/frontend PowerShell windows for error output.' -ForegroundColor Gray
    Write-Host "To stop the services, press Ctrl+C in each window or close them." -ForegroundColor Gray
    Write-Host ''
    exit 1
}

# ── 7. Open Default Browser & Print Stop Instructions ────────────────────────
Write-Host ''
Write-Host "Opening $FrontendUrl in your default browser..." -ForegroundColor Cyan
Start-Process $FrontendUrl

Write-Host ''
Write-Host 'SecurePulse is running:' -ForegroundColor Green
Write-Host "  Frontend : $FrontendUrl" -ForegroundColor White
Write-Host "  Backend  : http://127.0.0.1:$BackendPort (Health: $BackendHealth)" -ForegroundColor White
Write-Host ''
Write-Host 'How to stop both services:' -ForegroundColor Cyan
Write-Host '  1. Switch to the "SecurePulse Backend" PowerShell window and press Ctrl+C (then close it).' -ForegroundColor Gray
Write-Host '  2. Switch to the "SecurePulse Frontend" PowerShell window and press Ctrl+C (then close it).' -ForegroundColor Gray
Write-Host ''

