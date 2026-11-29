#!/usr/bin/env bash
# HornEye demo -- scans https://example.com (the safe public demo target)
# and saves the report to examples/sample-report.txt
set -e
cd "$(dirname "$0")"

echo "[1/3] Checking Python..."
python3 --version

echo "[2/3] Scanning example.com (non-interactive)..."
python3 horneye.py example.com --output examples/sample-report.txt --no-color

echo "[3/3] Done. Report saved to examples/sample-report.txt"
echo ""
echo "--- Report preview (first 30 lines) ---"
head -30 examples/sample-report.txt
