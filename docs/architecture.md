# Python plugin architecture

## Build baseline

The target is Linux ELF x86-64, Wireshark 5.0 and the standard GIL build of CPython 3.14. The development baseline was TShark and `pkg-config wireshark` 5.0.1, CPython 3.14.10 (`python-3.14-embed`, `libpython3.14.so`), GCC 16.2.1, Clang 23.1.7, CMake 4.5.2, pkgconf 3.0.11 and uv 0.14.0. Use a C23 compiler and CMake 3.21 or later. The interpreter used by uv must have a matching shared embedding library, headers and standard library.

The `native` submodule records [wirebridge-native v1.0.0](https://github.com/IamPierrot/wirebridge-native/tree/v1.0.0) at `4b28bef6d28aa987f541c58d744780632a5419d1e4b295c514a92bdca497c328`. The earlier proposal named `63ba14f0bb60b646f9abb4fc5397340ddca4a2c74c7aa0c9d32a86c78f529c47`. Its public headers are identical, but the release includes packaging and a Wireshark 4.4 source compatibility fix. Use the release to match installed packages. `WB_ABI_VERSION` is 1, SONAME is `libwirebridge.so.1`; these are independent of the plugin version and the Wireshark major/minor from the build headers. `pkg-config --modversion wirebridge` returned `1.0.0` after extracting the checksummed Arch release into a private prefix. Link the installed library, not the submodule sources. Rebuild when any host ABI changes.

## Trust and lifetime

Scripts are as privileged as native plugins. Only launch the host with an environment, interpreter, SDK and script paths you control. Never derive paths from packet content. `WIREBRIDGE_SCRIPTS` is an ordered colon-separated list of absolute `.py` files. No discovery, site hooks, working directory, user site or `PYTHONPATH`. Scripts share one interpreter, but execute in separate globals. Do not depend on sibling imports, virtual environment activation, arbitrary binary extensions or unload hooks. The supported import surface is the SDK and the matching Python standard library.

`WB_PLUGIN` attaches the four callbacks. Host registration calls `freeze` once. If an interpreter is already active, the later adapter declines registration; use one adapter with several scripts. Isolated initialization and import happen before handoff, never in a packet callback. Scripts register specs, then registration closes and setup runs in registration order. A setup or import failure disables the bundle. EPAN checks table names, bindings and heuristic parents at handoff. Restart to change scripts, plugins or interpreter. No `Py_Finalize` on capture cleanup.

| Resource | Owner and lifetime |
| --- | --- |
| Interpreter, modules, callbacks, frozen registry | Process lifetime. The host thread releases the GIL between calls. |
| Protocols, labels, bindings, preferences | C copies stable through host exit. EPAN may replace preference strings. |
| `tvbuff_t`, `packet_info`, trees | EPAN only; borrowed for one call. Python gets immutable copies, including bytes and protocol names. |
| `wb_result` | One preorder C batch. `wb_release` frees the separate `malloc`-compatible fields, values, calls, call text, protocol and info blocks. Nested data lives inside those blocks. |
| Cache and state | Per-protocol Python storage. Capture init and cleanup clear it. Preference changes publish immutable snapshots and invalidate stale cached results. |

Host callbacks are synchronous. Match has no state. Python validates accepted results before marshalling; the native core checks the whole batch again before changing columns or trees. A decline is normal. Exceptions, invalid data and bridge failures have distinct statuses. Diagnostics are bounded and omit packet contents and exception text. Python never calls EPAN. Child calls run after Python returns, so the adapter holds no GIL across native child dissection.

## Cost and safety checks

On the baseline host, dispatching the 13-byte `examples/mmt.py` packet with caching off took 12.9–13.5 µs per call across three runs of 10,000 calls. This includes Python validation and packing, not EPAN, packet copying or C marshalling. Reproduce from the checkout:

```sh
uv run python - <<'PY'
import timeit
import examples.mmt
from wirebridge.registry import _registry, Packet
from wirebridge.runtime import Runtime

runtime = Runtime(_registry.freeze())
packet = Packet(bytes(13), number=1)
print(timeit.repeat("runtime.dispatch(0, -1, packet)", number=10000, repeat=3, globals=globals()))
PY
```

`sh tests/sanitize.sh` checks 10,000 mixed dispatches and 1,000 partial conversion failures with ASan, UBSan and the Python debug allocator. The harness checks reference counts and cleanup. LeakSanitizer is disabled because the interpreter and registry intentionally survive process shutdown. This check does not prove zero process-exit leaks. See [API limits](api.md#limits-at-a-glance) and [state budgets](state.md).
