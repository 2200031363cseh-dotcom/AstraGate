@echo off
title AstraGate self-test
cd /d "%~dp0"
echo.
echo   This attacks a temporary copy of AstraGate on this computer only.
echo   Your own AstraGate and its data are not touched. It takes a few minutes.
echo.
if not exist .venv-test ( py -3 -m venv .venv-test || python -m venv .venv-test || goto fail )
.venv-test\Scripts\python -m pip install -q --disable-pip-version-check -r requirements.txt || goto fail
.venv-test\Scripts\python -m pip install -q --disable-pip-version-check pytest || goto fail
echo Running > test-result.txt
echo   [1 of 3] Automated tests
.venv-test\Scripts\python -W ignore -m pytest -q --tb=short -p no:cacheprovider tests >> test-result.txt 2>&1
echo   [2 of 3] Live attacks
.venv-test\Scripts\python tests\attack_live.py >> test-result.txt 2>&1
echo   [3 of 3] Sudden stops
.venv-test\Scripts\python tests\attack_crash.py >> test-result.txt 2>&1
echo FINISHED >> test-result.txt
echo.
findstr /r /c:"passed" /c:"failed" /c:"BROKE" /c:"held$" /c:"hard kills" test-result.txt
echo.
echo   Details are in test-result.txt
pause
exit /b
:fail
echo   The test could not be set up. Check your internet connection.
pause
