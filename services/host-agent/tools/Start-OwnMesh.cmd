@echo off
setlocal DisableDelayedExpansion
"%~dp0host-agent.exe" %* -desktop -config "%~dp0host-agent.json"
if errorlevel 1 (
  echo See README.md for setup and manual startup.
  pause
  exit /b 1
)
