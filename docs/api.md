# WireBridge Python API

Import `wirebridge as wb` from a trusted plugin script. The SDK passes Python values, not Wireshark pointers. Register at script load time. Return data from callbacks; never call EPAN directly. Packet contents are untrusted, even when a table selector matches.

```python
import wirebridge as wb


def dissect(packet: wb.Packet) -> wb.Result:
    if len(packet.data) < 2 or packet.data[0] != 0x42:
        return wb.Result()
    return wb.Result(True, len(packet.data), info=f"Code {packet.data[1]}", fields=[
        wb.ResultField(0, 0, 2, children=[wb.ResultField(1, 1, 1)]),
        wb.ResultField(2, 2, 0, value=len(packet.data) - 2, generated=True),
    ])


wb.register(wb.ProtocolSpec(
    "Beacon Sample", "BEACON", "beacon_sample", dissect,
    fields=[
        wb.FieldSpec(0, "Header", "beacon_sample.header", wb.FieldType.NONE),
        wb.FieldSpec(1, "Code", "beacon_sample.code", wb.FieldType.UINT8,
                     wb.Display.HEX, values={1: "Ping", 2: "Pong"}),
        wb.FieldSpec(2, "Body size", "beacon_sample.size", wb.FieldType.UINT32),
    ],
    bindings=[wb.Binding("udp.port", uint=49000)],
))
```

The constructors below are frozen dataclasses. Use the indicated enum members, not their integer codes. Use exact Python scalar types: for example, `True` is not an integer selector and `1` is not a boolean. Collection arguments take lists or tuples; label maps take an integer-to-string mapping. The SDK validates descriptors at registration and results after callback return, not when constructing each object.

## Registration

`register(spec)` copies descriptors, including nested lists and label maps, and retains callback objects. Registration order determines setup order. Register one or more protocols before startup freezes the bundle. A duplicate or invalid descriptor raises `ValueError` or `TypeError`; late registration is an error. An uncaught script, registration or setup exception prevents the bundle from starting. Native handoff checks collisions with Wireshark's existing registrations and table compatibility.

`ProtocolSpec(name, short_name, filter, dissect, fields=(), bindings=(), heuristics=(), tables=(), preferences=(), setup=None, stateful=False, cache=CachePolicy())`

- `name` and `short_name` are nonblank and independently unique. `filter` is a unique identifier of at least two characters, not a reserved display-filter token such as `and`, `contains`, `eq`, `true` or `nan`. Protocol and field filters share a namespace across the bundle.
- Identifiers start with a lowercase ASCII letter. Subsequent characters may be lowercase ASCII letters, digits, `_`, `-` or `.`. No trailing or consecutive dots. Text must be valid UTF-8, without NULs, at most 4096 **encoded bytes** per string. This includes metadata, labels, selectors, columns and messages. Raw packet bytes are not text.
- `setup() -> None` runs once after registration closes and before handoff. Raise an exception to signal failure. `dissect(packet: Packet) -> Result` is required. A callback exception, wrong return type or malformed accepted batch fails that dissection. The host emits bounded diagnostics; a normal decline is quiet.
- `fields`, `bindings`, `heuristics`, `tables` and `preferences` contain the corresponding specs described below. `stateful` enables a transaction per dissection. Caching is opt-in.

### Selection

`Binding(table, kind=BindingKind.UINT, uint=0, string='')` selects by table identifier, not display-filter expression.

- `BindingKind.UINT`: `uint` is 0–4294967295. `tcp.port`, `udp.port`, `sctp.port` and `ethertype` cap it at 65535; `ip.proto` at 255.
- `BindingKind.STRING`: `string` is a nonblank key. For example, `wb.Binding('media_type', wb.BindingKind.STRING, string='application/x-beacon')`. `media_type` requires string keys.
- `BindingKind.DECODE_AS`: leave both keys at their defaults. For example, `wb.Binding('udp.port', wb.BindingKind.DECODE_AS)` makes the protocol selectable without assigning a port. Other protocols may offer Decode As on the same table, but a protocol must not repeat it.

Unused keys must retain their defaults. Typed selectors must be unique across the bundle, including enabled default port preferences. A table has only one selector type. `TableSpec(table, name, kind=BindingKind.UINT)` declares a new uniquely named numeric or string table, with a nonblank display name, on the owning protocol. Other protocols can bind to it.

`HeuristicBinding(parent, name, match, enabled=True)` adds an independently enabled heuristic to a parent such as `udp`. Both strings are identifiers; `name` is unique across the bundle. `match(packet: Packet) -> bool` must be side-effect free. It receives no state. A miss leaves the parent unchanged. A hit proceeds to dissection; heuristics and regular bindings can coexist.

## Packet snapshot

`Packet(data, number=0, src='', dst='', has_ports=False, src_port=0, dst_port=0, layers=(), reported_length=None, visited=False, selector=0, string_selector='', buffer_offset=0, can_desegment=False, conversation_id=0, protocol_layer=0, state=None, preferences={})`

- `data` is an owned immutable `bytes` copy of the current buffer, which may be a subset or a reassembled PDU. `captured_length` is `len(data)`. `reported_length` defaults to that length in manually created packets. It can exceed captured length; check `len(data)` before parsing.
- `number` is the frame number. `visited` reflects Wireshark's frame visit flag, not transaction replay. `src` and `dst` are address strings or empty. Use `has_ports` to distinguish missing (zero) ports from genuine zero values. `layers` is a tuple of protocol filter names in host stack order, outermost first.
- `selector` and `string_selector` are the host's current numeric and string match keys (zero and empty when unset). A direct child handle can inherit the parent's selector. `buffer_offset` is the raw buffer offset or −1 when unavailable. Do **not** add it to result offsets. `can_desegment` indicates a complete capture and permission to request more TCP data.
- `conversation_id` and `protocol_layer` are the native conversation index and current layer number for stateful protocols, otherwise zero. Neither is a pointer. `state` is a call-local `State` or `None`. `preferences` is a read-only mapping keyed by local name, empty if none are declared. Packet metadata and preferences are snapshots, not live views.

## Registered fields and returned values

`FieldSpec(id, name, filter, type, display=Display.NONE, encoding=Encoding.DEFAULT, blurb='', bitmask=0, values={}, group=ExpertGroup.NONE, severity=ExpertSeverity.NONE)`

`id` is an unsigned 32-bit integer unique within the protocol, including zero. `name` is nonblank. `filter` must start with the protocol filter followed by a dot, then a nonempty suffix. `blurb` supplies optional help text.

`ResultField(id, offset, length, children=(), value=None, generated=False, bit_offset=0, bit_length=0, message='')`

Each item references a registered ID. `offset` and `length` are nonnegative byte counts relative to **the start of `packet.data`**, including for children. The whole range must fit; an empty range can begin at the end. Children need not lie inside their parent's highlight. Repeated IDs and sibling order are preserved. `generated=True` marks a computed item but does not supply a value or relax validation.

`value=None` requests native decoding. An explicit value instead uses the range only for highlighting; a zero-length highlight is valid for an explicit value of any supported type. No wrapper constructors or coercions are needed.

| `FieldType` | Wire range in bytes | Explicit `value` |
| --- | --- | --- |
| `NONE` | Any, including 0; grouping item | Not allowed |
| `BOOL` | 1 | `bool` |
| `UINT8`, `UINT16`, `UINT32`, `UINT64` | 1, 2, 4, 8 | `int` from 0 through 2ⁿ−1 for width n |
| `INT8`, `INT16`, `INT32`, `INT64` | 1, 2, 4, 8 | `int` from −2ⁿ⁻¹ through 2ⁿ⁻¹−1 |
| `STRING` | Any, including 0 | `str` |
| `CSTRING` | Nonempty, exactly one NUL at the end | `str` without a terminator |
| `BYTES` | Any, including 0 | `bytes`, up to 4096 bytes, including embedded zeros |
| `IPV4`, `IPV6`, `MAC` | 4, 16, 6 | `bytes` of the same fixed size, in network order |
| `FLOAT`, `DOUBLE` | 4, 8 | Python `float`, packed as IEEE binary32 or binary64 |
| `TIME` | 4 or 8 seconds bytes, displayed in UTC | `Timestamp(seconds, nanos=0)` with signed 64-bit seconds and 0–999999999 nanos |
| `BITS` | Exact covering bytes, see below | Not allowed |
| `EXPERT` | Any, including 0 | Use `message`, not `value` |

`Display.NONE` selects the native default (decimal for integers and bits). `Display.DECIMAL` is available for integers and bits; `Display.HEX` only for unsigned integers and bits. `Encoding.DEFAULT` means big-endian for numbers, UTF-8 for strings. `Encoding.BIG_ENDIAN` and `Encoding.LITTLE_ENDIAN` apply to integers, booleans, floats, doubles and times. `Encoding.UTF8` and `Encoding.ASCII` apply to both string types. Other combinations are invalid.

- Mask an unsigned integer or boolean with `bitmask` fitting its width. `values` supplies nonblank labels for unsigned integers or `BITS`. Masked keys are **after** shifting away trailing zero bits and must respect holes in the mask. For `bitmask=0x30`, keys `0..3` are valid; an explicit integer still supplies the original pre-mask value. For `BITS`, labels can use the full unsigned 64-bit range but a mask is invalid.
- For `BITS`, `bit_offset` is 0–7 from the most significant bit of the first byte, `bit_length` is 1–64, and `length` must equal `(bit_offset + bit_length + 7) // 8`. For example, `wb.ResultField(3, 0, 2, bit_offset=6, bit_length=4)` crosses a byte boundary. Both bit arguments must be zero for other types.
- An `EXPERT` descriptor requires a nonzero group and severity and no `blurb`. Its item cannot be generated or have children. An empty `message` displays the registered name; otherwise supply a nonblank message. Other types cannot have expert metadata or messages.
- `ExpertGroup`: `NONE`, `CHECKSUM`, `SEQUENCE`, `RESPONSE_CODE`, `REQUEST_CODE`, `UNDECODED`, `REASSEMBLE`, `MALFORMED`, `DEBUG`, `PROTOCOL`, `SECURITY`, `COMMENTS`, `DECRYPTION`, `ASSUMPTION`, `DEPRECATED`, `RECEIVE`, `INTERFACE`, `DISSECTOR_BUG`. `ExpertSeverity`: `NONE`, `COMMENT`, `CHAT`, `NOTE`, `WARN`, `ERROR`. `NONE` is reserved for ordinary fields.

## Results, TCP and children

`Result(accepted=False, consumed=0, protocol='', info='', fields=(), calls=(), desegment_offset=0, desegment_length=0)`

`Result()` declines without changing the tree or columns; remaining members are ignored. Acceptance requires `0 < consumed <= len(packet.data)`. All highlights and calls use the captured buffer, not `consumed`, except for a pending TCP request. `protocol` defaults to the short name. `info` supplies the Info column. Accepted protocols are filterable even without fields. An invalid item or call rejects the entire batch before tree or column changes.

To request TCP reassembly, require `packet.can_desegment`, consume the entire captured buffer and set `desegment_offset` to the first byte of the incomplete PDU (strictly before the end). `desegment_length` is the **additional** positive byte count or `wb.ONE_MORE_SEGMENT` (−1). The unfinished suffix must have room to grow within 16 MiB; an exact request must also fit. Only the completed prefix may have fields or calls. At offset zero, return neither: the host displays no prefix and no state commits. Outside a request both desegmentation values must be zero. TCP handles sequence numbers, retransmissions and reassembly.

```python
def fixed_record(packet):
    size = len(packet.data)
    prefix = size - size % 12
    if prefix != size and packet.can_desegment:
        return wb.Result(True, size, desegment_offset=prefix,
                         desegment_length=12 - (size - prefix))
    return wb.Result(True, prefix) if prefix else wb.Result()
```

`ChildCall(offset, length, handle='', binding=None)` requests a nonempty subset by **one** target: a nonblank trusted dissector name such as `wb.ChildCall(4, 12, handle='data')` or a numeric/string key such as `wb.ChildCall(4, 12, binding=wb.Binding('beacon_sample.kind', uint=1))`. Decode As is not a child selector. Native code resolves handles and validates tables before applying the parent. A missing handle or invalid table rejects the batch. A valid table can have no matching entry. After parent display, calls run synchronously in order, each with its own subset starting at zero. A child decline does not roll back the parent. The native core bounds nesting and fan-out; EPAN exceptions during child execution stop the remaining calls.

## Preferences, state and cache

`PreferenceSpec(name, title, kind, default, description='', table='')` declares a local setting. `name` is a unique identifier without hyphens and must not begin with the protocol filter followed by `.` or `_`. `title` is nonblank. `PreferenceKind.BOOL` takes `bool`, `UINT` takes a 32-bit unsigned `int`, `STRING` takes `str`, and `PORT` takes an `int` from 0 to 65535 plus `table='udp.port'`, `'tcp.port'` or `'sctp.port'`. Only `PORT` has a table; zero disables that binding. For example, declare `wb.PreferenceSpec('port', 'Listen port', wb.PreferenceKind.PORT, 49000, table='udp.port')` **instead of** a duplicate static binding. Use `-o beacon_sample.port:49001` in TShark and read `packet.preferences['port']`. The host manages rebinding. Invalid updates or occupied ports leave existing settings in place.

Set `stateful=True` for `packet.state`. `State` is a protocol interface, not a constructor. `StateScope.CAPTURE`, `StateScope.CONVERSATION` and `StateScope.FRAME` select namespaces within the protocol and capture. `get(scope, key)` returns `bytes` or `None`; `set(scope, key, value)` stages bytes, and `delete(scope, key)` stages removal. Reads include staged writes. Only a first validated acceptance with a complete prefix commits. `replay` is a bool independent of `packet.visited`; on replay the callback sees the original pre-call state and `saved_frame(key)` can read a frame annotation from the original commit. It returns `None` when absent or on the first pass. Do not retain the transaction: access after the callback raises `RuntimeError`. Avoid external side effects because contention can cause retries. See [state details](state.md).

```python
def count_packet(packet):
    if not packet.data:
        return wb.Result()
    scope = wb.StateScope.CONVERSATION
    state = packet.state  # register with stateful=True
    count = int.from_bytes(state.get(scope, 'count') or b'\0', 'big') + 1
    state.set(scope, 'count', count.to_bytes(8, 'big'))
    return wb.Result(True, len(packet.data), info=f'Packet {count}')
```

`CachePolicy(enabled=False, max_entries=256, max_bytes=4194304)` enables bounded reuse of validated immutable results for deterministic callbacks. Both limits must be nonnegative signed 64-bit integers, positive when enabled. Keys distinguish protocol, capture/configuration generation, frame, offset, selectors and payload identity. Stateful dissection, heuristic invocation and unknown or empty buffer identities bypass reuse. Capture resets and changed preferences invalidate old state and cache generations without unregistering protocols. No native packet buffer is retained.

## Limits at a glance

| Scope | Maximum |
| --- | --- |
| Bundle | 64 protocols, 16 heuristics, 32 declared tables |
| Protocol | 4096 fields, 4096 value labels total, 4096 bindings, 64 preferences |
| Packet | 16 MiB captured data, 256 layer names |
| Text or explicit byte value | 4096 bytes each |
| Result | 4096 field occurrences including aliases, depth 32 with roots at 1, 32 calls |
| Native child chain | 8 nesting levels, 64 calls across the chain |
| State | Nonempty UTF-8 keys up to 4096 bytes, values up to 4096 bytes, 4096 distinct scoped writes including deletes per call, 64 MiB logical budget per protocol generation, 64 contention attempts |
