#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
uv build --out-dir "$work/dist"
uv venv --python 3.14 "$work/env"
uv pip install --python "$work/env/bin/python" --no-index "$work"/dist/*.whl
(cd "$work" && env -u PYTHONPATH uv run --no-project --python "$work/env/bin/python" wirebridge build)
sh tests/abi.sh "$work/wirebridge_py.so"
sh tests/dissect.sh "$work/wirebridge_py.so" -k test_mmt
