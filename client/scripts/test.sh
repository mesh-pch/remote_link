#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
"${CARGO:-cargo}" fmt --all --check
"${CARGO:-cargo}" clippy --workspace --all-targets --locked -- -D warnings
"${PYTHON:-python3}" scripts/check-desktop-features.py
"${CARGO:-cargo}" test --workspace --locked
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$ROOT/runtime:$ROOT/tests${PYTHONPATH:+:$PYTHONPATH}"
"${PYTHON:-python3}" -m unittest discover -s tests -p 'test_*.py' -q
