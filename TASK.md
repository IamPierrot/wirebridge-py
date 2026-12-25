# TASK.md — Native Wireshark Dissector SDK (C23 + Embedded CPython)

## 0. Objective

Build a Python SDK with feature parity to `wirebridge-go`, sharing the `wirebridge-native` C core (`libwirebridge.so.1`). Users write Python dissectors only; the resulting plugin loads directly in Wireshark and TShark, running CPython in the host process without ZMQ, IPC, a subprocess, Go or a separate bridge.

```text
trusted .py scripts ──import──► embedded CPython ──► Python registry
                                         │
Wireshark EPAN ◄── libwirebridge.so.1 ◄── C23 adapter ──► C-owned descriptors/result batch
```

**Baseline:** Linux amd64, Wireshark 5.0, CPython 3.14, C23, CMake 3.21+. The `wirebridge-native` v1.0.0 tag is `4b28bef6d28aa987f541c58d744780632a5419d1e4b295c514a92bdca497c328` (`WB_ABI_VERSION` 1); see [the compatibility audit](docs/architecture.md). Keep Python and Go builds independent.

### Release Scope

| Release | Scope |
| --- | --- |
| v0.1 | Python-only plugin build with embedded CPython, explicit trusted script loading, one protocol, UDP integer binding, basic fields, isolated TShark test. |
| v0.2 | Go/Wirego parity: registration, all field/result types, nested/explicit/generated values, string and numeric bindings, heuristics, metadata, optional cache, lifecycle and diagnostics. |
| v0.3 | Multiple protocols in one bundle, state, preferences, hardening, sanitizers, CI, benchmarks/limits documentation. |
| v0.4+ | Extended parity with Go Section 10: Decode As, TCP reassembly, expert info, child dissectors/custom tables, conversations, additional field types and distribution. |

Versions are planning targets and may change. Do not claim untested features.

### Beta verification

`0.1.0b1` is a build for review, not a published release. Reproduce from the root on the [recorded host](docs/architecture.md):

- `uv sync --locked` and `uv run -m unittest tests.test_registry tests.test_runtime tests.test_validation`: 37 SDK tests. The SDK imports without Wireshark or Go.
- Follow [Development](README.md#development) for CMake, CTest, `tests/abi.sh` and `tests/sanitize.sh`. GCC and Clang passed the debug-allocator and ASan/UBSan harness. Process-exit leak detection is disabled; see the architecture notes.
- `PYTHONMALLOC=debug sh tests/dissect.sh build/wirebridge_py.so`: 24 isolated TShark tests including two-pass captures and multiple adapter loading. The README payload produced `0x2a` and `7`. Wireshark started offscreen with the capture and display filter; no interactive GUI verification.
- `sh tests/package.sh` builds a wheel from the sdist, installs offline into a fresh virtual environment, builds a plugin and checks MMT dissection. `uv build` and `uv publish --dry-run dist/*` check the PyPI artifacts without uploading.
- The independent `wirebridge-go/examples/minimal` build with `CGO_ENABLED=1 go build -buildmode=c-shared -o /tmp/minimal.so .` linked without Python. With a private native install, add its library directory to `LIBRARY_PATH` as well as the loader and pkg-config paths.
- `.github/workflows/check.yml` defines the Linux x86-64 compiler matrix. Require passing checks and review before merging and tagging. No other target is certified.

## 1. Reference Audit and Baseline (P0)

- [x] Read `AGENTS.md`, inspect the repository and record the pinned `wirebridge-native` version/commit and `WB_ABI_VERSION` in `docs/architecture.md`.
- [x] Audit the current `wirebridge-go` public API, docs (`docs/api.md`, `docs/fields.md`, `docs/tcp.md`, `docs/child.md`, `docs/state.md`, `docs/prefs.md`) and integration tests. Record Python parity targets and any intentional differences in `docs/wirego-migration.md`.
- [x] Record the Wirego v2.1.0 reference commit and differences already captured by the Go migration audit. Do not copy GPL upstream source; reproduce behavior independently and keep attribution/license notes current.
- [x] Verify the toolchain and record versions: Python 3.14 and embedding development headers/library (`python3-config --embed --cflags --ldflags` or pkg-config), Linux amd64, Wireshark 5.0 development headers, libwireshark, libwsutil, TShark, C23 compiler and pkg-config. Verify `pkg-config --modversion wirebridge` succeeds after installing/build the native library.
- [x] Add the `native/` submodule pin, MIT `LICENSE`, `.gitignore` for build/plugin/capture artifacts, and initial documentation skeleton. Do not commit `.so`, generated headers or captures.
- [x] Define the ownership table, trust boundary, CPython lifecycle policy and supported interpreter/extension model in `docs/architecture.md`.

**Acceptance:** Complete API/parity audit, verified toolchain baseline, pinned native dependency and documented build/ownership contract; Python support does not require Go.

## 2. Feature Matrix (Go and Wirego Parity)

| Area | Python target | Priority |
| --- | --- | --- |
| Plugin packaging and loading | Python-only plugin build; adapter `.so` exports Wireshark entry points; explicit trusted script configuration; no ZMQ/process/Go | P0 |
| Registration | `ProtocolSpec`, protocol identity, deep-copied descriptors, optional `setup`, freeze, errors for invalid/late/duplicate registration | P0 |
| Fields | `FieldSpec`, all Go field types, type/display/encoding rules, masks and value labels, expert fields, fixed limits | P0/P1 |
| Results | `Protocol`/`Info`/`Accepted`/`Consumed`, nested `ResultField`, explicit/generated values, whole-batch validation, no partial tree mutation | P0/P1 |
| Detection | Numeric and string bindings, Decode As bindings, custom tables, heuristics with match/enabled state, mixed detection | P0/P1 |
| Packet metadata | Number, addresses, ports, layer stack, captured/reported length, visited, selectors, buffer offset, TCP desegmentation flag, conversation/layer identity | P1 |
| Cache | Optional bounded cache, off by default, safe keys, capture reset, configuration invalidation, heuristic/stateful bypass | P1 |
| State | Capture/conversation/frame scopes, transactional reads/writes, replay and `SavedFrame`, redissection/idempotency, budgets/reset | P1/P2 |
| Preferences | Bool/uint/string/port preferences, immutable callback snapshots, port rebinding through native core, validation/conflict handling | P1/P2 |
| TCP reassembly | Requested offset/additional length semantics, one-more-segment, parsed prefix rules, `CanDesegment`, tests | P2 |
| Child dissectors | `ChildCall` by handle/table binding, custom table declarations, argument/range validation, nested calls, failure behavior | P2 |
| Lifecycle and diagnostics | Capture init/cleanup reset, bounded logging, callback exception classification, GIL/refcount safety, no interpreter teardown on reset | P0/P1 |
| Packaging and CI | Python ABI/interpreter documentation, ABI checks, isolated integration, sanitizers/fuzzing, supported matrix | P0 throughout |

The Python SDK must match the semantics in the Go API docs and tests; names in the illustrative API are not final until documented in `docs/api.md`.

## 3. Target API (Proposed Contract)

Use Pythonic `snake_case` fields and typed public objects. No `ctypes` pointers, EPAN constants or native handles are public. This is illustrative; final names and error behavior must be documented before implementation claims parity.

```python
# trusted example script: mmt.py
import wirebridge as wb

def dissect(packet: wb.Packet) -> wb.Result:
    if len(packet.data) < 13:
        return wb.Result()  # declined

    return wb.Result(
        accepted=True,
        consumed=len(packet.data),
        protocol="MMT",
        info=f"Type: {packet.data[0]}",
        fields=[
            wb.ResultField(id=1, offset=0, length=1),
            wb.ResultField(id=2, offset=1, length=4),
            wb.ResultField(id=3, offset=5, length=8),
        ],
    )

wb.register(wb.ProtocolSpec(
    name="MMT Protocol",
    short_name="MMT",
    filter="mmt",
    fields=[
        wb.FieldSpec(id=1, name="Type", filter="mmt.type",
                     type=wb.FieldType.UINT8, display=wb.Display.HEX),
        wb.FieldSpec(id=2, name="Connection ID", filter="mmt.conn_id",
                     type=wb.FieldType.UINT32, display=wb.Display.HEX,
                     encoding=wb.Encoding.BIG_ENDIAN),
        wb.FieldSpec(id=3, name="Packet Number", filter="mmt.pkt_num",
                     type=wb.FieldType.UINT64, display=wb.Display.DECIMAL,
                     encoding=wb.Encoding.BIG_ENDIAN),
    ],
    bindings=[wb.Binding(table="udp.port", kind=wb.BindingKind.UINT, uint=9000)],
    dissect=dissect,
))
```

The contract must cover the Go model and extensions:

- `ProtocolSpec`: `name`, `short_name`, `filter`, `fields`, `bindings`, `heuristics`, `tables`, `preferences`, optional `setup`, `dissect`, `stateful`, `cache`. `register()` copies descriptors and retains callbacks; scripts must not call EPAN. Uncaught import/registration/setup exceptions are converted to diagnostics and disable that plugin quietly, never abort the host.
- `FieldSpec`: local `id`, `name`, qualified `filter`, `type`, `display`, `encoding`, optional `blurb`, `bitmask`, `values`, `group` and `severity` for expert fields. Support Go field types: none, bool, uint/int 8/16/32/64, fixed string, C string, bytes, IPv4, IPv6, MAC, float, double, time, bits and expert. Validate field/display/encoding combinations and limits instead of falling back to wrong types.
- `ResultField`: `id`, `offset`, `length`, recursive `children`, optional explicit `value` (typed values matching the registered type), `generated`, `bit_offset`/`bit_length` for bits, expert message. Offsets and lengths are relative to the supplied packet buffer, including children. Preserve order and repeated IDs. Zero-length ranges are valid only where Go allows them.
- `Result`: `accepted`, `consumed`, `protocol`, `info`, `fields`, `calls`, `desegment_offset`, `desegment_length`. A declined result changes nothing. Accepted requires `0 < consumed <= len(data)` (or the documented TCP request rules) and is filterable even with no fields. Reject malformed batches as a whole; never create a partial tree or change columns on rejection.
- `Binding`: numeric table selector (`table`, `kind=UINT`, `uint`), string selector (`kind=STRING`, `string`), or `Decode As` (`kind=DECODE_AS`). Selectors are typed table keys, not display-filter expressions.
- `HeuristicBinding(parent, name, enabled, match)`: `match(packet) -> bool`; misses change nothing. `match` must not mutate packet/tree/state or call EPAN. Mixed bindings and heuristics are allowed.
- `Packet`: immutable/read-only `data` (owned bytes copy), `number`, `src`, `dst`, `src_port`, `dst_port`, `has_ports`, `layers`, `captured_length`, `reported_length`, `visited`, `selector`, `string_selector`, `buffer_offset`, `can_desegment`, `conversation_id`, `protocol_layer`, `state` and `preferences`. Unavailable values use documented empty/zero values. Do not expose borrowed EPAN buffers.
- `ChildCall`: either a trusted `handle` (dissector name/filter) or a typed `Binding` to a numeric/string table entry, with `offset` and `length` inside the packet. `TableSpec` declarations live on the owning protocol. Calls run synchronously after parent fields/columns through the native core; invalid handles/ranges reject the parent batch.
- `PreferenceSpec`: bool, uint, string and port kinds with local name, title, optional description/default and table for ports. Callback preference snapshots are immutable for the call. Port updates are handled by native preference registration/rebinding; Python must not call EPAN.
- `CachePolicy(enabled, max_entries, max_bytes)`: off by default. Cache only validated immutable results; keys include capture generation, protocol, frame, stable buffer identity/offset, selectors, full payload identity and configuration generation. Never cache across capture resets, preference changes or unsafe buffer identities; bypass heuristics/stateful protocols or unknown identities. State and cache must not retain packet buffers or EPAN pointers.
- `State`: capture/conversation/frame scopes, `get`/`set`/`delete`, transactional reads and atomic commit after validation, replay detection with pre-call reads and `saved_frame`, bounded keys/values/history, reset on capture init/cleanup. Match callbacks get no state. Packets are untrusted; bounds and malformed input must never crash.
- Limits mirror the native headers (`WB_MAX_PAYLOAD`, fields, depth, layers, protocols, heuristics, tables, calls, preferences, text and result sizes). Keep Python validation consistent with `bridge.h`; do not accept values the C core rejects or vice versa.

## 4. Python-Only Plugin Build and Embedded Interpreter (P0)

- [x] Define and document the user workflow from a Python dissector script to an installed adapter `.so` without writing C, Go or CMake in the user's plugin project. The build must use the installed `wirebridge` C headers/library via `pkg-config`, Wireshark headers/libraries and CPython embedding flags/library (`python3-config --embed` or pkg-config).
- [x] Implement the C23 adapter shared object with `WB_PLUGIN` from `wirebridge/plugin.h`. Export `plugin_register`, `plugin_describe`, `plugin_version`, `plugin_want_major` and `plugin_want_minor`; only this `.so` is copied into Wireshark's `epan/` directory.
- [x] Choose and document the explicit script configuration mechanism. Load only explicitly configured trusted scripts from explicit paths; set a controlled `sys.path`/module search path for the SDK and user modules. Never load scripts from a capture, packet text, remote source or the current working directory. Document interpreter/ABI requirements, extension-package import constraints and how user modules are made available.
- [x] Initialize embedded CPython at the correct lifecycle stage (`freeze` on the host thread, not `plugin_register` and never during packet dissection/reset) using `PyConfig` with `Py_InitializeFromConfig`. Handle initialization failure with a bounded diagnostic and a failing registration; do not partially register descriptors.
- [x] Register `freeze`, `dispatch`, `reset` and `preferences` callbacks through `wb_runtime`. `plugin_register` must only attach the runtime; protocol registration, script imports and descriptor snapshotting happen through native registration/handoff.
- [x] Define and document interpreter shutdown policy. Never call `Py_Finalize`/reinitialize on capture reset or preference reload. State clearly that plugin replacement requires restarting Wireshark/TShark unless safe finalization is proven.
- [x] Build checks: exported plugin symbols, `NEEDED` dependencies include `libwirebridge.so.1`, Wireshark libraries and the expected CPython embedding library; no `libzmq`, Go runtime, subprocess dependency or missing libraries. Rebuild requirements for Wireshark major.minor or CPython ABI changes are documented.
- [x] Verify from an isolated temporary profile: install only the adapter in the personal `epan/` directory found via `tshark -G folders`, check `-G plugins`, `-G protocols` and `-G fields`, and dissect a synthetic UDP packet. Confirm an unconfigured/cwd script is not executed.

**Gate A:** A Python-only plugin builds without Go, loads in TShark in process, registers a protocol and dissects a synthetic capture; script loading is restricted to explicit trusted configuration. Compilation alone is insufficient.

## 5. Embedded CPython Safety, Marshalling and Lifecycle (P0/P1)

- [x] Centralize CPython usage in the C adapter. Manage the GIL/thread state on every C→Python call; release it before returning to native C. Keep all Python calls on the host callback thread and never call EPAN/GLib from Python.
- [x] Catch and clear every Python exception at the adapter boundary (including `KeyboardInterrupt`, `SystemExit` and callback errors). Convert failures to the appropriate native status (`WB_CALLBACK`, `WB_INVALID`, `WB_FAILURE`), emit bounded `wirebridge:` diagnostics without payloads/PII, and never let an exception or unwinding cross into EPAN.
- [x] Marshal descriptors into C-owned `wb_protocol`/`wb_field`/`wb_binding`/`wb_heuristic`/`wb_table`/`wb_preference` storage using owned allocations and strings. Validate/copy all Python strings as UTF-8, reject NULs where forbidden, and keep label tables and descriptor storage alive for the process lifetime.
- [x] Marshal packets from C into owned immutable Python objects (bytes and metadata copies), never exposing tvbuff/packet_info pointers. Marshal Python results into a C-owned `wb_result`: preorder items with depths, explicit `wb_value` data packed in the owning allocation, column text, child calls and TCP request fields. Respect all `WB_MAX_*` limits before allocation.
- [x] Ensure every non-null pointer freed by `wb_release` (`fields`, `values`, `calls`, `call_text`, `protocol`, `info`) is a separate `malloc`-compatible allocation, with nested value strings/bytes packed as required by the native README/ABI. Release all allocations and Python references on every exit path, including validation errors and exceptions.
- [x] Implement lifecycle callbacks: `reset` clears Python cache/state/generations only; `preferences` copies current native values into a new immutable snapshot for the callback and tracks configuration-generation invalidation. Never reset registration, never free C descriptor storage, never touch the interpreter lifecycle during capture events.
- [x] Recover from invalid Python return objects (wrong types, out-of-range ints, booleans passed where ints are required, non-bytes, recursive structures, oversized collections, keys with embedded NULs) with deterministic errors, not crashes. Keep Python validation errors clear while relying on native `wb_validate` as the final authority.
- [x] Handle reentrancy/redissection, child calls, capture reloads and repeated preference handoffs without deadlocks, use-after-free or stale object references. Document whether Python callbacks may be invoked more than once and any non-thread-safe user assumptions.

**Gate B:** Invalid specs, malformed results, callback exceptions, repeated/heuristic calls and error paths leave the host alive with deterministic diagnostics, no partial tree/column changes and no reference or allocation leaks.

## 6. Python SDK Core Parity: Model, Fields, Results and Registry (P0/P1)

- [x] Implement the pure-Python public model, enums/constants, dataclasses and validation matching `wirebridge-go` semantics. Deep-copy registration metadata and reject duplicate/conflicting identities, invalid filters, unknown display/type combinations, invalid labels/masks/encodings and registration after freeze.
- [x] Implement all field types, display modes and encodings listed in Section 3, including signed/unsigned widths, 64-bit integers, bytes, IPv4/IPv6/MAC, float/double, time, bitfields, masks and value labels. Reject incompatible combinations rather than falling back.
- [x] Implement result construction/validation for nested fields, repeated IDs, zero/edge ranges, explicit values of matching types, generated items, expert messages, column protocol/info text, `FieldNone` groups and child calls. Enforce whole-batch validation, depth/count/size limits and no tree mutation on rejection.
- [x] Implement the registry with deterministic ordering, setup invocation before handoff, freeze semantics, per-protocol indexes and multiple protocols in one plugin bundle. Registration after freeze and duplicate protocol/filter/table/heuristic claims return explicit errors.
- [x] Implement field/value helpers and expert group/severity mappings with the same semantics as Go's fields docs. Keep public names documented and stable before examples/tests rely on them.
- [x] Add synthetic fixtures and TShark integration tests matching Go's MMT, nested-fields and extended-field expectations: `-T fields`, JSON/PDML where supported, display filters, endianness, 64-bit values, strings/bytes, explicit/generated values, masks/labels and expert info. Verify accepted results with no fields remain filterable and malformed results do not corrupt the tree.

**Gate C:** Python SDK validation and marshalling pass unit tests and a TShark capture covering typed, nested, explicit, generated, expert and malformed-result behavior with exact values and no partial mutations.

## 7. Detection, Metadata, Lifecycle, Cache, State and Preferences (P1/P2)

- [x] Implement numeric and string bindings and Decode As entries against native tables; validate table existence, selector types/ranges and duplicate/conflicting bindings. Add heuristic registration with parent, unique name and default enabled state; test mixed detection and unmatched traffic left to the parent dissector.
- [x] Expose full packet metadata with exact Go semantics: number, captured/reported lengths, source/destination addresses, optional ports, layer stack order, visited flag, numeric/string selectors, buffer offset, TCP `can_desegment`, conversation ID and protocol layer. Document unavailable values and non-Go-visible fields.
- [x] Implement capture init/cleanup reset hooks through native `reset`: discard cache and all state namespaces/generations without dropping descriptors or the Python registry. Verify repeated capture reloads and preference changes.
- [x] Implement optional bounded result cache (disabled by default) with entry/byte bounds and Go-compatible safe keys and invalidation. Verify no caching for heuristics, stateful callbacks, empty/unknown-identity buffers or stale captures; copy immutable results and never retain native packet pointers.
- [x] Implement stateful protocols equivalent to Go: `CaptureScope`, `ConversationScope`, `FrameScope`, transactional reads/staged writes, atomic commit only on accepted valid results, replay with pre-call reads and `SavedFrame`, key/value/history limits, bounded contention and reset. Test out-of-order, repeated and two-pass dissection; do not commit on rejection, callback error or TCP request without a prefix.
- [x] Implement preferences equivalent to Go: bool/uint/string/port specs, immutable snapshots per call, defaults, validation and native port binding/rebinding. Test `tshark -o <filter>.<name>:<value>`, unchanged reapply, occupied port conflicts, cache invalidation and invalid updates leaving bindings intact.

**Gate D:** Detection, metadata, lifecycle, cache, state and preference behaviors have implementation, regression tests and docs matching the Go parity rows, or an explicit documented BLOCKED reason.

## 8. Extended Features and Multi-Protocol Support (P2)

- [x] Implement Decode As registration/selectable dissector handles through native bindings, including TShark `-d` selection and coexistence with default port bindings.
- [x] Implement TCP desegmentation/reassembly requests with Go semantics: `can_desegment`, `desegment_offset`, additional `desegment_length`, one-more-segment, parsed-prefix display and consumed-length handling. Do not replace TCP sequence/reassembly logic. Test segmented PDUs, multiple PDUs per segment, retransmission, out-of-order traffic and both single-pass and `-2`.
- [x] Implement child dissector calls and custom table declarations with handle/binding selection, range validation, call/depth limits, synchronous ordering, selector inheritance, nested WireBridge callbacks and native failure behavior. Test using the same fixtures/expectations as Go's child integration suite.
- [x] Implement conversation/capture/frame state and preferences in the Python layer as specified above; verify no tvbuff pointers or stale state survive capture reset.
- [x] Keep multiple protocols in one adapter bundle isolated (field IDs per protocol, shared filters rejected, separate handles/caches/state/preferences). Decide and test behavior for two independent Python adapter `.so` files in one process; document any single-interpreter/shared-package limitation instead of claiming isolation that is not tested.
- [x] Implement bounded diagnostics/logging through the adapter without leaking payloads or flooding stderr; ensure all native status codes and panic/exception equivalents are classified consistently.
- [x] Stress and fuzz pure-Python validation, malformed packet parsing, nested recursion limits, empty/large payloads, invalid UTF-8/NULs, callback failures and capture reloads. Run native/adapter sanitizers or Valgrind where compatible and document any ASan/CPython conflicts.

**Gate E:** Extended Go features have Python parity with tests and docs, multiple protocols in one bundle work deterministically, memory is stable under stress, and multi-adapter support/limits are documented.

## 9. Testing, CI, Documentation and Distribution (P0 throughout, P2 completion)

- [x] Provide Python unit tests for the pure SDK (`unittest`), C adapter/sanitizer checks, fixture generator (stdlib only) and isolated integration runner. Fixtures must mirror Go's synthetic captures and assertions (MMT, wrong port, truncated/short, nested, fields, heuristics, media type, multi-protocol, state, preferences, TCP, child, probe/malformed cases) without requiring Go at test time.
- [x] Integration tests use a temporary `HOME`/XDG profile, locate the personal `epan` directory with `tshark -G folders`, install only the adapter `.so` there as an unprivileged user, and restore/avoid system paths. Check `-G plugins`, `-G protocols`, `-G fields`, exact `-T fields`/JSON/PDML values, `-2` two-pass output and exit codes. Verify rejected packets leave columns/tree unchanged, accepted empty-field packets are filterable, and `missing decoder`/dissector errors fail the test.
- [x] ABI tests verify exported symbols, dynamic dependencies and absence of unwanted dependencies (`libzmq`, Go runtime, subprocess). Verify Python-only build does not require Go and separate Go SDK build is unaffected; document target ABI/interpreter mismatches and rebuild workflow.
- [x] CI runs on the primary Linux amd64 target with pinned CPython 3.14 and Wireshark 5.0 (GCC and Clang where available), including native build, Python unit tests, ABI checks, sanitizers where supported and EPAN integration—not just compilation. Add Linux arm64 only when runners and the native library are available and tested.
- [x] Documentation: README covers native library installation, Python requirements, explicit trusted script configuration, one-command plugin build/install, isolated testing, conceptual flow, limitations and links to API/docs. `docs/api.md` documents every public type, callback, limit, error behavior and example. `docs/architecture.md` documents ownership, GIL/interpreter lifetime, trust boundary, shutdown/reload limits and CPython extension constraints. Add `docs/wirego-migration.md` with the v2.1.0 reference mapping and differences.
- [x] Examples: minimal recognition, MMT typed fields, nested fields, heuristic, multi-protocol, preferences, state, TCP and child calls, each runnable from trusted explicit configuration without user C/Go/CMake. Keep shared fixture expectations aligned with Go.
- [x] Packaging/distribution: document required system packages (Python embedding headers/library, Wireshark/Python ABI matching, `libwirebridge` install), supported distribution/target matrix, `pkg-config`/loader paths and versioning/release policy. Keep generated `.so` and captures out of source control. Publish tags only after review, merge and passing CI; no untested platform claims.

**Gate F (Definition of Done):** A Python-only plugin builds without Go, loads in Wireshark/TShark natively, and provides equivalent Go/Wirego parity features and regression coverage across the gates above, with explicit documentation of trust, interpreter lifecycle, limits and unsupported combinations. The Go SDK build remains independent of Python.

## 10. References

- `wirebridge-go` repository: `README.md`, `AGENTS.md`, `TASK.md`, `docs/api.md`, `docs/fields.md`, `docs/tcp.md`, `docs/child.md`, `docs/state.md`, `docs/prefs.md`, `docs/architecture.md`, `docs/wirego-migration.md` and `tests/integration/`.
- `wirebridge-native` repository: `README.md`, `include/wirebridge/bridge.h`, `include/wirebridge/plugin.h`, `src/`, `tests/` and the v1.0.0 tag.
- Wirego v2.1.0: https://github.com/quarkslab/wirego/releases/tag/v2.1.0 (behavior reference only; no transport or code copied).
- CPython embedding documentation: https://docs.python.org/3/extending/embedding.html and the C API/GIL, `PyConfig` and `Py_InitializeFromConfig` references for the pinned Python version.
- Wireshark plugin and EPAN documentation: https://www.wireshark.org/docs/wsar_html/ and https://github.com/wireshark/wireshark/tree/master/doc/plugins.example
