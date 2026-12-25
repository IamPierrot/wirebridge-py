#!/bin/sh
set -eu
WB_TEST_PLUGIN=$(realpath -e "${1:?usage: sh tests/dissect.sh path/to/adapter.so}")
export WB_TEST_PLUGIN
shift
cd "$(dirname "$0")/.."
exec uv run --no-project --python 3.14 -m unittest discover -s tests/integration -t . "$@"
