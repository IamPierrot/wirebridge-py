# Capture state, redissection and preferences

Wireshark can dissect a buffer more than once. For example, `tshark -2` can revisit a frame after the parser has seen later frames. Callback order is not necessarily frame order. A callback may also run again after a concurrent commit. Keep callbacks deterministic; do not use `not packet.visited` or `not packet.state.replay` as an exactly-once guard for I/O.

## State in a dissector

Set `stateful=True` on the `ProtocolSpec`. The following callback numbers accepted messages separately for each Wireshark conversation:

```python
import wirebridge as wb


def dissect(packet):
    if not packet.data:
        return wb.Result()
    state = packet.state
    scope = wb.StateScope.CONVERSATION
    number = int(state.get(scope, "count") or b"0") + 1
    state.set(scope, "count", str(number).encode())
    state.set(wb.StateScope.FRAME, "annotation", str(number).encode())
    return wb.Result(accepted=True, consumed=len(packet.data), info=str(number))
```

`packet.state` is `None` for ordinary protocols and all heuristic `match` calls. A matched stateful protocol gets state when its `dissect` callback runs. A stateful dissection requires a nonzero frame number. Use the state only on the current callback thread and only until the callback returns. Later access raises `RuntimeError`.

| `wb.StateScope` | Shared by |
| --- | --- |
| `CAPTURE` | All calls for this protocol in this analysis |
| `CONVERSATION` | Both directions of one Wireshark conversation |
| `FRAME` | All inputs to this protocol for this frame, including different sub-buffers |

`state.get(scope, key)` reads the value, or `None` if missing. `state.set(scope, key, value)` and `state.delete(scope, key)` stage changes immediately visible to `get`. An empty value (`b""`) is distinct from a missing key. Keys are nonempty `str` values of at most 4096 UTF-8 bytes without NULs. Values are `bytes` of length 0–4096 and may contain arbitrary binary data. Invalid arguments raise `TypeError` or `ValueError`. A call can change at most 4096 distinct scoped keys, including deletes. Changing one key repeatedly consumes one slot.

### Commit and replay

An accepted result that passes Python validation commits all staged changes together. A decline, a callback exception, an invalid result or a TCP desegmentation request with no complete prefix commits nothing. A valid TCP request with a complete prefix can commit. This happens before C marshalling and native application; a failure there cannot roll back the Python commit.

The first successful commit establishes the order, even if `visited` was already true. An input is identified by frame number, conversation ID, protocol occurrence, buffer offset, reported length, both selectors and a SHA-256 digest of the captured bytes. Unknown offsets are allowed. Two identical inputs with those identifiers count once. If one callback parses multiple messages, track their identities in application keys. The history stores no tvbuff, packet object or source buffer.

`state.replay` is a Boolean. On replay the dissector runs again, starting with the values that existed **before** its original commit in every scope. Staged writes still affect local reads but are discarded. In the example, a repeated dissection therefore returns the same number. `state.saved_frame("annotation")` reads frame state **immediately after** that input's original commit. It ignores later commits and the current callback's staged writes. It returns `None` on the first call or if no annotation was present at that point.

The runtime does not hold a state lock while executing callbacks. If another input commits between reading a snapshot and publishing a result, the runtime runs the callback again with a fresh snapshot. After 64 conflicting attempts it fails the dispatch without committing. This includes reentrant calls to the same protocol. Do not assume that the GIL serializes whole callbacks. Synchronize any separate shared Python objects yourself.

Each protocol has a 64 MiB logical history budget per generation. A committed input costs 128 bytes plus the UTF-8 length of the string selector, even for read-only calls. Each committed change costs 128 bytes plus its key and value lengths (zero value bytes for a delete). An over-budget commit fails atomically. Existing inputs can still replay. No history is evicted, because eviction could count a redissection twice. These charges are not a process memory limit.

## Optional result cache

Caching is off by default. Enable it only if skipping a callback is safe, for example `cache=wb.CachePolicy(enabled=True, max_entries=256, max_bytes=4194304)`. Both bounds must be positive. A hit reuses the validated immutable batch or a clean decline. Callback errors and invalid results are never cached. Concurrent misses can both run, and eviction allows a later call to run again.

Each protocol has a separate least-recently-used cache. A hit requires equal metadata, including `visited`, layer order, selectors, offsets and lengths, and equality of the entire payload, not just its hash. Each inserted key owns a detached bytes copy for that comparison. The runtime retains no native pointer or `Packet` object. The byte budget charges the sizes of the key, reply and their tuple elements, including strings, explicit values and payload bytes. Shared values are charged per occurrence; mapping and allocator overhead are excluded. Entries larger than the budget are skipped.

Stateful protocols, heuristic dispatch (including `dissect` after a match), unnumbered frames, empty buffers and unknown buffer offsets bypass the cache. A protocol with both fixed bindings and heuristics can still cache the ordinary route.

## Capture and preference changes

Capture initialization and cleanup discard all caches and state histories. The registered descriptors and current preferences survive. Each callback retains its original generation, so a callback already running during a reset cannot repopulate the new cache or history. Field IDs, state keys, preferences and caches are local to the registered protocol.

Declare defaults in `ProtocolSpec.preferences`. Both `match` and `dissect` read an immutable mapping such as `packet.preferences["port"]`. A missing key raises `KeyError`. Defaults apply before any update. `setup` is a registration callback, not a preference-change or capture-reset hook.

| `wb.PreferenceKind` | Value |
| --- | --- |
| `BOOL` | `True` or `False` |
| `UINT` | Integer from 0 through 4294967295 |
| `STRING` | Up to 4096 UTF-8 bytes without NULs |
| `PORT` | Integer from 1 through 65535 on `udp.port`, `tcp.port` or `sctp.port`; zero disables this binding |

Use a port preference **instead of** a fixed binding for that selector. For example, `-o demo.port:49004` changes the `port` preference of the `demo` protocol in TShark. The native core checks for occupied destinations before publishing the snapshot and rebinding. An invalid or conflicting update leaves the previous settings and bindings in force. An unchanged handoff preserves the cache and history. A changed snapshot starts a fresh cache or state history for that protocol alone.

## Packet metadata

`data` is an owned immutable bytes snapshot, `captured_length` is its length, and `reported_length` is the length reported by the tvbuff. Use captured bytes for indexing. `number` is the frame number (zero if unavailable). `src` and `dst` are the current address strings, empty when absent. `has_ports` distinguishes absent ports from zero-valued `src_port` and `dst_port`. `layers` lists available protocol filter names in the host's stack order, from the head to the current layer. `visited` reflects the host frame flag, not the state commit history.

`selector` and `string_selector` reflect the current unsigned and string matches, with zero and `""` as defaults. `buffer_offset` is the raw offset or `-1` when unavailable. Result ranges are relative to the supplied bytes, not this raw offset. `can_desegment` is true only for a TCP buffer with host permission and equal captured and reported lengths.

For stateful protocols the native core finds or creates the conversation even for a heuristic candidate. `conversation_id` is its capture-local index (zero is valid); `protocol_layer` is the protocol occurrence in the frame. Both are zero for ordinary protocols. Callbacks receive no EPAN pointers, native tree, writable columns or handles to the host's conversation objects.
