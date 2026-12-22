@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
where python >nul 2>nul
if %ERRORLEVEL% EQU 0 (
  python "%SCRIPT_DIR%rubber-stamp\scripts\prgate.py" %*
  exit /b %ERRORLEVEL%
)
python3 "%SCRIPT_DIR%rubber-stamp\scripts\prgate.py" %*
exit /b %ERRORLEVEL%
