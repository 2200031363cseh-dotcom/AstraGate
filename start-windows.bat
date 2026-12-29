@echo off
title AstraGate
cd /d "%~dp0"
if exist .venv\ready goto run
echo.
echo   Setting up AstraGate for the first time. This takes a minute or two.
echo   Please leave this window open.
echo.
if not exist .venv ( py -3 -m venv .venv || python -m venv .venv || goto fail )
.venv\Scripts\python -m pip install -q --disable-pip-version-check -r requirements.txt || goto fail
echo done> .venv\ready
:run
echo   Starting AstraGate. Keep this window open while you use it.
.venv\Scripts\python -m astragate serve --local --open
echo.
echo   AstraGate has stopped.
pause
exit /b
:fail
echo.
echo   Setup failed. Check your internet connection, and install Python 3.11
echo   or newer from python.org. Then try again.
pause
