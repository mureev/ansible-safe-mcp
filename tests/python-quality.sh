#!/usr/bin/env bash
# Run from the repository root in the test environment.
set -euo pipefail

if [[ $(python -m ruff --version) != 'ruff 0.14.10' ]]; then
    echo 'Install ruff==0.14.10 in the test environment.' >&2
    exit 1
fi
python -m ruff check --no-cache .
python -m ruff format --check --no-cache .
