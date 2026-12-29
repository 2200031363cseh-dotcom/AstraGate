#!/usr/bin/env bash
# Checks AstraGate's dependencies for known security problems.
# Run it monthly. Needs internet (it looks up a public vulnerability database).
set -e
python3 -m pip install --quiet --upgrade pip-audit
echo "Checking dependencies for known vulnerabilities..."
pip-audit -r requirements.txt --desc on
echo "If it says 'No known vulnerabilities found', you are up to date."
