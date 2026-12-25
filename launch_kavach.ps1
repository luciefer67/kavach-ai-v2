<#
.SYNOPSIS
  Kavach AI v2 - One-Command Production Launch Script (Windows)
#>

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

Write-Host "=======================================================" -ForegroundColor DarkGray
Write-Host "  KAVACH AI v2 - Production SOC Launch" -ForegroundColor White
Write-Host "=======================================================" -ForegroundColor DarkGray

if (Get-Command docker -ErrorAction SilentlyContinue) {
    Write-Host "[1/3] Starting Loki + Grafana SIEM containers..." -ForegroundColor Cyan
    docker compose -f docker/loki.yaml -f docker/grafana.yaml up -d | Out-Null
} else {
    Write-Host "[1/3] Docker not found; running with local forensic vault." -ForegroundColor Yellow
}

$UvicornExe = Join-Path $RepoRoot ".venv\Scripts\uvicorn.exe"
if (-not (Test-Path $UvicornExe)) {
    Write-Error "Virtual environment not found at .venv\Scripts\uvicorn.exe"
    exit 1
}

Write-Host "[2/3] Platform Routes on Port 8000 (Grafana on Port 3000):" -ForegroundColor Green
Write-Host "  Website      : /"
Write-Host "  SOC Console  : /console"
Write-Host "  WebSocket    : /ws/telemetry"
Write-Host "  API Docs     : /docs"
Write-Host "  Honeypot     : /decoy-admin"
Write-Host ""
Write-Host "[3/3] Launching FastAPI + WebSocket Telemetry Engine..." -ForegroundColor Cyan
& $UvicornExe backend.api.main:app --host 0.0.0.0 --port 8000
