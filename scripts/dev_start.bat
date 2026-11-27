@echo off
setlocal
cd /d "%~dp0\.."

echo ==========================================================
echo Starting DocSign on Windows (FastAPI + React Vite)
echo ==========================================================

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev_start.ps1"
