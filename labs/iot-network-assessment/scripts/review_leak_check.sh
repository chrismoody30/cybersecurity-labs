#!/usr/bin/env bash
# review_leak_check.sh: kept for the old command name; the check now lives in review_leak_check.py
# (fail-closed, scans every shared file including reviews/). See that file for the rules.
# Usage: scripts/review_leak_check.sh <review-folder> [--terms <private-terms-file>]
# Read-only. Exit 0 = PASS, 1 = FAIL.

set -euo pipefail                                                  # stop on any error
exec python3 -I "$(dirname "${BASH_SOURCE[0]}")/review_leak_check.py" "$@"   # hand over all arguments
