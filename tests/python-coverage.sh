#!/usr/bin/env bash
# Run from the repository root with the dependencies pinned in offline-tests.yml.
set -euo pipefail

temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
export COVERAGE_FILE="$temp/.coverage"
for suite in tests/test_*.py; do
    echo "$suite"
    python -B -m coverage run "$suite"
done
python -B -m coverage run -m unittest discover -s collections/ansible_collections/rollbacktimer/guard/tests/unit
python -B -m coverage combine
python -B -m coverage report --fail-under=70
