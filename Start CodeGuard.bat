@echo off
cd /d "%~dp0"
py -3 scripts\launch-browser.py %*
if errorlevel 1 (
  echo CodeGuard could not start. Check that Python 3.11 or newer is installed.
  pause
)
