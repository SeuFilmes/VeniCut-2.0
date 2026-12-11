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
if not defined PY (
  python3 -c "import sys" >nul 2>&1 && set "PY=python3"
)
if not defined PY goto :nopython

%PY% -c "import scapy" >nul 2>&1
if errorlevel 1 (
  echo Instalando dependencias...
  %PY% -m pip install --quiet --upgrade pip
  %PY% -m pip install --quiet scapy
)

%PY% -c "import mitmproxy" >nul 2>&1
if errorlevel 1 (
  echo Instalando mitmproxy...
  %PY% -m pip install --quiet mitmproxy
)

if not exist "%SystemRoot%\System32\Npcap" (
  echo.
  echo [AVISO] Npcap nao encontrado. Sem ele o scapy nao captura pacotes.
  echo         Baixe em https://npcap.com/#download e marque
  echo         "WinPcap API-compatible Mode" durante a instalacao.
  echo.
  pause
)

%PY% venicut.py %*
pause
exit /b

:nopython
echo.
echo Python nao encontrado neste PC.
echo   1 - Instalar automaticamente pelo winget
echo   2 - Abrir a pagina de download
echo.
choice /c 12 /n /m "Opcao [1/2]: "
if errorlevel 2 start "" https://www.python.org/downloads/windows/
if errorlevel 1 (
  winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
  echo.
  echo Instalado. Feche esta janela e rode o run.bat de novo.
)
pause