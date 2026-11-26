@echo off
chcp 65001 >nul
cd /d "%~dp0"

:: Yönetici izni istemeden doğrudan Sürücüsüz (Anti-Cheat Dostu) mod için başlatır
if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m superdpi %*
) else (
    uv run pythonw -m superdpi %*
)
