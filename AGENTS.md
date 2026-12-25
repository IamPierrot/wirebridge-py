# Repository Guidelines

## Project Overview

WireBridge Python will let authors write Wireshark and TShark dissectors in Python. A native EPAN plugin embeds CPython in the host process and links `libwirebridge.so.1`. No Go runtime, IPC, ZMQ or subprocess belongs in the packet path. Keep Python and Go builds independent.

**Planning only:** this checkout contains `TASK.md` and `AGENTS.md`. The SDK, adapter, tests and build scripts below are planned. Start with the smallest unblocked item in `TASK.md` §1. Do not claim parity from the proposal.

## Architecture & Data Flow

1. **Attach:** `WB_PLUGIN` exports the Wireshark entry points. `plugin_register` only attaches a `wb_runtime` callback table. Never initialize Python or register protocols here.
2. **Freeze:** on the host thread, initialize CPython once with `PyConfig` and `Py_InitializeFromConfig`. Control `sys.path`. Import only explicitly configured trusted scripts, never from the working directory, captures, packet text or remote sources. Scripts call `wirebridge.register(...)`. Copy validated descriptors into process-lifetime C storage and reject late registrations.
3. **Dispatch:** copy the native snapshot into an immutable Python `Packet`. Invoke `match` or `dissect` synchronously. Convert the complete `Result` to one C-owned `wb_result` batch. Native `wb_validate` must pass before changing columns or trees. A decline changes nothing.
4. **Reset:** clear capture state and cache, not registration or the interpreter. Publish immutable preference snapshots and invalidate stale cache entries. Never call `Py_Finalize` on reset or reload. Restart the host to replace plugins.

## Key Directories

| Planned path | Responsibility |
| --- | --- |
| `src/wirebridge/` | Pure Python models, validation, registry, cache and state. Keep importable without native libraries. |
| `adapter/` | C23 plugin entry, CPython embedding, callbacks, ownership and diagnostics. Only this layer includes both Python and EPAN headers. |
| `native/` | Pinned `wirebridge-native` submodule. Change shared C upstream first; never copy its sources or headers here. |
| `tests/`, `examples/` | Deterministic captures, isolated host checks and runnable trusted dissectors. |

## Development Commands

Record the baseline before implementation:

```sh
python3 --version
python3-config --embed --cflags --ldflags
cc --version
cmake --version
pkg-config --modversion wireshark wirebridge
tshark -v
```

Planned root commands, **not runnable yet**:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build
ctest --test-dir build --output-on-failure
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py'
sh tests/abi.sh
sh tests/sanitize.sh
sh tests/dissect.sh "$plugin"  # path to the built adapter .so
```

No lint command is configured. `TASK.md` §4 leaves the user build command and script configuration mechanism open. Document both when implemented.

## Code Conventions & Common Patterns

- Use four spaces, `snake_case`, typed Python dataclasses and `wb_py_` for private C symbols. Map enums explicitly. Use fixed-width ABI types.
- Keep callbacks on the host thread. Acquire and release the GIL for every Python entry. Never call EPAN or GLib from Python or use background threads to mutate the registry or state.
- Catch and clear all exceptions at the adapter boundary, including `SystemExit` and `KeyboardInterrupt`. Distinguish `WB_REJECT`, `WB_CALLBACK`, `WB_INVALID` and `WB_FAILURE`. Rate-limit `wirebridge:` diagnostics; omit payloads and PII.
- Treat packet bytes as hostile. Require `0 <= offset <= caplen` and `0 <= length <= caplen - offset`. Never authorize reads using reported length. Check widths, UTF-8, NUL placement and `WB_MAX_*` limits before allocation.
- Never expose borrowed EPAN pointers. Release Python references on every exit. Give `wb_release` separate `malloc`-compatible allocations for `fields`, `values`, `calls`, `call_text`, `protocol` and `info`; pack nested data inside its owner.
- Commit staged state only after valid acceptance. Replay repeated frames without double writes. Keep caching off by default, bound entries and bytes, and bypass heuristic, stateful and unknown-identity calls.

## Important Files

- Read `TASK.md` before editing. §3 proposes the API; §§4–9 define acceptance gates. Record blockers with the failing command, error and required environment.
- `native/include/wirebridge/{bridge,plugin}.h` define the ABI and plugin exports. `TASK.md` specifies commit `63ba14f0bb60b646f9abb4fc5397340ddca4a2c74c7aa0c9d32a86c78f529c47`, but the `v1.0.0` tag resolves to `4b28bef6d28a`. Reconcile the pin in §1 before adding the submodule. Both use `WB_ABI_VERSION` 1.
- Keep `README.md`, `docs/api.md`, examples and tests aligned with public changes. Record ownership and interpreter limits in `docs/architecture.md`, parity and attribution in `docs/wirego-migration.md`. Preserve the MIT license once added. Do not copy Wirego source.

## Runtime/Tooling Preferences

Target Linux amd64, CPython 3.14 with embedding headers, Wireshark 5.0, TShark, GLib, C23, CMake 3.21+ and `pkg-config`. Use the Python standard library for the SDK, fixtures and examples. Link the installed native library through `pkg-config wirebridge`. Derive Wireshark ABI versions from matching headers. Rebuild on Wireshark major/minor or CPython ABI changes.

## Testing & QA

- Add `unittest` regressions for each bug. Cover duplicate specs, freeze, malformed results, truncation, callback exceptions, preference changes, resets and out-of-order replay. Fuzz validation. Check adapter cleanup with `PYTHONMALLOC=debug` and sanitizers or Valgrind.
- Use a temporary `HOME` and XDG profile. Find Personal Plugins with `tshark -G folders`; install only the adapter `.so` in its `epan/` directory without `sudo`. Verify unconfigured scripts never run.
- Check `tshark -G plugins`, `-G protocols` and `-G fields`. Dissect synthetic UDP traffic normally and with `-2`. Assert exact fields, columns and exit codes. Rejection must leave the tree untouched; accepted packets without fields must remain filterable.
- Inspect exports with `nm -D --defined-only` and dependencies with `readelf -d` and `ldd`. Require the native, Wireshark and CPython libraries, with no missing libraries, Go runtime or `libzmq`. Keep generated binaries and captures out of Git. Compilation alone does not prove dissection.
