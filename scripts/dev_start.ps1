# 1-Click Native Start Script for DocSign on Windows
# Starts FastAPI Backend (port 8000) and React Vite Frontend (port 5173)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
Set-Location $ProjectDir

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "🚀 STARTING DOCSIGN NATIVE ENVIRONMENT (Windows)" -ForegroundColor Green
Write-Host "   Mode: Native Windows (FastAPI + Vite React)" -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Virtual Environment & Dependencies
if (-not (Test-Path "venv")) {
    Write-Host "[*] Creating virtual environment..." -ForegroundColor Gray
    python -m venv venv
    .\venv\Scripts\python.exe -m pip install --upgrade pip
    .\venv\Scripts\python.exe -m pip install -r requirements.txt
    .\venv\Scripts\python.exe -m pip install "sqlalchemy<2.1.0,>=2.0.28"
}

# 2. .env configuration
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[+] Created .env from .env.example" -ForegroundColor Green
}

# 3. Ensure directories exist
if (-not (Test-Path "data\db")) { New-Item -ItemType Directory -Path "data\db" -Force | Out-Null }
if (-not (Test-Path "data\storage\documents")) { New-Item -ItemType Directory -Path "data\storage\documents" -Force | Out-Null }
if (-not (Test-Path "data\tmp")) { New-Item -ItemType Directory -Path "data\tmp" -Force | Out-Null }

# 4. Alembic migrations & Seed
$env:PYTHONPATH = "."
.\venv\Scripts\alembic.exe upgrade head
.\venv\Scripts\python.exe scripts\seed_users.py

# 5. Frontend dependencies
if (-not (Test-Path "frontend\node_modules")) {
    Write-Host "[*] Installing frontend dependencies..." -ForegroundColor Gray
    Push-Location frontend
    npm install
    Pop-Location
}

# 6. Start services
Write-Host "[*] Starting FastAPI Backend on http://localhost:8000 ..." -ForegroundColor Cyan
$backend = Start-Process -FilePath ".\venv\Scripts\uvicorn.exe" -ArgumentList "backend.app.main:app", "--host", "127.0.0.1", "--port", "8000", "--no-proxy-headers", "--reload" -PassThru

Write-Host "[*] Starting Vite Frontend on http://localhost:5173 ..." -ForegroundColor Cyan
Push-Location frontend
$frontend = Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev", "--", "--host", "localhost", "--port", "5173" -PassThru
Pop-Location

Write-Host ""
Write-Host "✨ DocSign is ready!" -ForegroundColor Green
Write-Host "👉 Frontend Web: http://localhost:5173" -ForegroundColor Yellow
Write-Host "👉 Backend API:  http://localhost:8000 (Swagger: http://localhost:8000/docs)" -ForegroundColor Yellow
Write-Host ""
Write-Host "Press Ctrl+C to stop all services."

try {
    Wait-Process -Id $backend.Id, $frontend.Id
} finally {
    Stop-Process -Id $backend.Id -ErrorAction SilentlyContinue
    Stop-Process -Id $frontend.Id -ErrorAction SilentlyContinue
}
