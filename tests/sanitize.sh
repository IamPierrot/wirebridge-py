#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cmake -S . -B "$work" -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_FLAGS='-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all' \
    -DPython3_EXECUTABLE="$(uv run --no-project --python 3.14 python -c 'import sys; print(sys.executable)')"
cmake --build "$work" --target adapter_test
# The interpreter and registered descriptors live until host exit, by contract.
ASAN_OPTIONS=detect_leaks=0 ctest --test-dir "$work" -R '^adapter$' --output-on-failure
