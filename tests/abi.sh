#!/bin/sh
set -eu
plugin=${1:-build/wirebridge_py.so}
exports=$(nm -D --defined-only --format=posix "$plugin" | cut -d' ' -f1 | LC_ALL=C sort)
expected='plugin_describe
plugin_register
plugin_version
plugin_want_major
plugin_want_minor'
if [ "$exports" != "$expected" ]; then
    printf 'Unexpected exports:\n%s\n' "$exports" >&2
    exit 1
fi
needed=$(readelf -d "$plugin" | grep NEEDED)
for dep in libwirebridge.so.1 libwireshark.so libwsutil.so libpython3.14.so; do
    printf '%s\n' "$needed" | grep -F "[$dep"
done
libs=$(ldd "$plugin")
if printf '%s\n' "$libs" | grep -E 'not found|libzmq|libgo\.'; then exit 1; fi
if nm -D "$plugin" | grep -E '(_cgo|wbGo|runtime\.| (fork|execve|popen|system)(@|$))'; then exit 1; fi
