@echo off
REM Checks AstraGate's dependencies for known security problems. Run monthly.
python -m pip install --quiet --upgrade pip-audit
echo Checking dependencies for known vulnerabilities...
pip-audit -r requirements.txt --desc on
echo If it says "No known vulnerabilities found", you are up to date.
pause
