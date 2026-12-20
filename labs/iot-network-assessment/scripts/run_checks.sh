#!/usr/bin/env bash
# run_checks.sh: reruns Checks 2, 4 and 5 (used for Check 6 after reviewer fixes).
# Usage: scripts/run_checks.sh <date> [baseline-date]   e.g. scripts/run_checks.sh 2026-12-19 2026-12-17
# Read-only: runs tests and checkers, changes no files. Exit 0 only if all three pass.

set -uo pipefail                     # no 'set -e': run every check even if one fails

# --- Settings ---
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # project root
DATE="${1:?usage: run_checks.sh <date>}"                  # which findings/report set
# Only YYYY-MM-DD or YYYY-MM-DD-HHMMSS: no '/', '..' or anything that could leave the folders
if [[ ! "$DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}(-[0-9]{6}(-[0-9]+)?)?$ ]]; then
  echo "run_checks.sh: date must look like 2026-12-17 (or 2026-12-17-153000)" >&2
  exit 2
fi
if [[ $# -gt 2 ]]; then                                   # never ignore an extra argument
  echo "usage: run_checks.sh <date> [baseline-date]" >&2
  exit 2
fi
BEFORE="${2-}"                                            # optional baseline date
BEFORE_ARGS=()                                            # extra arguments for Check 4
if [[ $# -eq 2 ]]; then                                   # given, even if empty: validate it
  if [[ ! "$BEFORE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}(-[0-9]{6}(-[0-9]+)?)?$ ]]; then
    echo "run_checks.sh: baseline date must look like 2026-12-17" >&2
    exit 2
  fi
  BEFORE_ARGS=(--before "$BASE/findings/findings-$BEFORE.json")
fi
FINDINGS="$BASE/findings/findings-$DATE.json"
PUBLIC="$BASE/reports/IoT-Assessment-$DATE-public.md"
FAIL=0                                                    # count of failed checks

# --- Check 2: parser unit tests on fake XML ---
echo "=== Check 2: parser tests ==="
python3 -I "$BASE/tests/test_analyze.py" 2>&1 || FAIL=$((FAIL+1))

# --- Check 4: report matches findings.json ---
echo "=== Check 4: report accuracy ==="
python3 -I "$BASE/scripts/verify_report.py" "$FINDINGS" "${BEFORE_ARGS[@]}" || FAIL=$((FAIL+1))

# --- Check 5: public report leak check ---
echo "=== Check 5: leak check ==="
python3 -I "$BASE/scripts/leak_check.py" "$PUBLIC" "$FINDINGS" || FAIL=$((FAIL+1))

# --- Overall result ---
echo "=== $((3-FAIL))/3 checks passed ==="
[[ $FAIL -eq 0 ]]
