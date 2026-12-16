@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title VeniceCut

net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" >nul 2>&1
  exit /b
)

set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY (
  python -c "import sys" >nul 2>&1 && set "PY=python"
)
if not defined PY goto :sem

%PY% -c "import scapy, PIL" >nul 2>&1
if errorlevel 1 (
  %PY% -m pip install --quiet scapy pillow
)

%PY% venicut.py %*
pause
exit /b

:sem
echo Instale o Python: winget install -e --id Python.Python.3.12
pause