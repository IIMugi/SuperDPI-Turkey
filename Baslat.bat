@echo off
chcp 65001 >nul
cd /d "%~dp0"

:: Yönetici yetkisi kontrolü (WinDivert çekirdek sürücüsü için gerekli)
net session >nul 2>&1
if %errorLevel% neq 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b
)

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m superdpi %*
) else (
    uv run pythonw -m superdpi %*
)
