"""Validate at the registration and callback boundaries before native allocation."""

from collections.abc import Mapping, Sequence
from dataclasses import replace
import re
import struct
from types import MappingProxyType

from .model import (
    ONE_MORE_SEGMENT, Binding, BindingKind, CachePolicy, ChildCall, Display,
    Encoding, ExpertGroup, ExpertSeverity, FieldSpec, FieldType as F,
    HeuristicBinding, Packet, PreferenceKind, PreferenceSpec, ProtocolSpec,
    Result, ResultField, TableSpec, Timestamp,
)

# wirebridge/bridge.h, ABI 1
MAX_PAYLOAD = 16 << 20
MAX_FIELDS = 4096
MAX_DEPTH = 32
MAX_STRING = 4096
MAX_LAYERS = 256
MAX_PROTOCOLS = 64
MAX_HEURISTICS = 16
MAX_TABLES = 32
MAX_CALLS = 32
MAX_PREFERENCES = 64
_U32 = (1 << 32) - 1
_U64 = (1 << 64) - 1
_I64 = (1 << 63) - 1
_PORTS = ('udp.port', 'tcp.port', 'sctp.port')
_TABLE_MAX = dict.fromkeys((*_PORTS, 'ethertype'), 65535) | {'ip.proto': 255}
_RESERVED = frozenset('''eq ne all_eq any_eq all_ne any_ne gt ge lt le bitand
    bitwise_and contains matches not and or xor in any all true false nan inf infinity'''.split())
_IDENTIFIER = re.compile(r'[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*')
_UNSIGNED = {F.UINT8: 1, F.UINT16: 2, F.UINT32: 4, F.UINT64: 8}
_SIGNED = {F.INT8: 1, F.INT16: 2, F.INT32: 4, F.INT64: 8}
_WIDTH = _UNSIGNED | _SIGNED | {F.BOOL: 1, F.FLOAT: 4, F.DOUBLE: 8,
                               F.IPV4: 4, F.IPV6: 16, F.MAC: 6}


def _exact(value, expected: type) -> None:
    if type(value) is not expected:
        raise TypeError(f'expected {expected.__name__}')


def _integer(value: int, maximum: int, minimum: int = 0) -> None:
    _exact(value, int)
    if not minimum <= value <= maximum:
        raise ValueError(f'integer outside {minimum}..{maximum}')


def _sequence(values, limit: int) -> tuple:
    if type(values) is not tuple and type(values) is not list:
        raise TypeError('expected list or tuple')
    if len(values) > limit:
        raise ValueError('too many entries')
    return tuple(values)


def validate_text(value: str) -> bytes:
    _exact(value, str)
    if len(value) > MAX_STRING or '\0' in value:
        raise ValueError('oversized text or embedded NUL')
    data = value.encode('utf-8')
    if len(data) > MAX_STRING:
        raise ValueError('oversized UTF-8 text')
    return data


def _name(value: str) -> bytes:
    data = validate_text(value)
    if not value.strip():
        raise ValueError('blank name or label')
    return data


def _identifier(value: str) -> None:
    _exact(value, str)
    if len(value) > MAX_STRING or not _IDENTIFIER.fullmatch(value):
        raise ValueError('invalid identifier')


def _unique(seen: set, value, label: str) -> None:
    if value in seen:
        raise ValueError(f'duplicate {label}')
    seen.add(value)


def validate_packet(packet: Packet) -> None:
    _exact(packet, Packet)
    _exact(packet.data, bytes)
    if packet.captured_length > MAX_PAYLOAD:
        raise ValueError('payload too large')
    for flag in packet.has_ports, packet.visited, packet.can_desegment:
        _exact(flag, bool)
    for number in (packet.number, packet.reported_length, packet.src_port,
                   packet.dst_port, packet.selector, packet.conversation_id):
        _integer(number, _U32)
    _integer(packet.protocol_layer, 255)
    _integer(packet.buffer_offset, 2**31 - 1, -(2**31))
    if packet.can_desegment and packet.reported_length != packet.captured_length:
        raise ValueError('cannot desegment truncated data')
    validate_text(packet.src)
    validate_text(packet.dst)
    validate_text(packet.string_selector)
    for layer in _sequence(packet.layers, MAX_LAYERS):
        validate_text(layer)


def validate_preference(spec: PreferenceSpec, value: bool | int | str) -> None:
    _exact(spec.kind, PreferenceKind)
    _exact(spec.table, str)
    if spec.kind == PreferenceKind.PORT:
        if spec.table not in _PORTS:
            raise ValueError('port preference requires a transport port table')
        _integer(value, 65535)
    elif spec.table:
        raise ValueError('only port preferences have a table')
    elif spec.kind == PreferenceKind.BOOL:
        _exact(value, bool)
    elif spec.kind == PreferenceKind.UINT:
        _integer(value, _U32)
    else:
        validate_text(value)


def _binding(b: Binding) -> None:
    _exact(b, Binding)
    _identifier(b.table)
    _exact(b.kind, BindingKind)
    _integer(b.uint, _TABLE_MAX.get(b.table, _U32))
    _exact(b.string, str)
    if b.kind != BindingKind.UINT and b.uint or b.kind != BindingKind.STRING and b.string:
        raise ValueError('unexpected selector')
    if b.kind == BindingKind.STRING:
        _name(b.string)
    if b.kind != BindingKind.DECODE_AS and (
        b.table in _TABLE_MAX and b.kind != BindingKind.UINT or
        b.table == 'media_type' and b.kind != BindingKind.STRING
    ):
        raise ValueError('incorrect selector type for table')


def _field(f: FieldSpec, prefix: str, remaining: int) -> FieldSpec:
    _exact(f, FieldSpec)
    _integer(f.id, _U32)
    _name(f.name)
    _identifier(f.filter)
    if not f.filter.startswith(prefix):
        raise ValueError('field filter must be protocol-qualified')
    validate_text(f.blurb)
    t = f.type
    _exact(t, F)
    _exact(f.display, Display)
    _exact(f.encoding, Encoding)
    _exact(f.group, ExpertGroup)
    _exact(f.severity, ExpertSeverity)
    if t == F.EXPERT:
        if not f.group or not f.severity or f.blurb:
            raise ValueError('expert requires group and severity, no blurb')
    elif f.group or f.severity:
        raise ValueError('expert metadata on a regular field')
    if f.display != Display.NONE and not (
        t in _UNSIGNED or t == F.BITS or t in _SIGNED and f.display == Display.DECIMAL
    ):
        raise ValueError('incompatible field display')
    if f.encoding in (Encoding.ASCII, Encoding.UTF8):
        if t not in (F.STRING, F.CSTRING):
            raise ValueError('character encoding on non-string field')
    elif f.encoding != Encoding.DEFAULT and not (
        t in _UNSIGNED or t in _SIGNED or t in (F.BOOL, F.FLOAT, F.DOUBLE, F.TIME)
    ):
        raise ValueError('unexpected byte order')

    limit = (1 << (8 * _UNSIGNED.get(t, 0))) - 1
    _integer(f.bitmask, 255 if t == F.BOOL else limit)
    if f.bitmask:
        # Keep holes in a sparse mask, not just the highest extracted bit.
        limit = f.bitmask // (f.bitmask & -f.bitmask)
    elif t == F.BITS:
        limit = _U64
    if not isinstance(f.values, Mapping):
        raise TypeError('expected a value label mapping')
    labels = {}
    for number, label in f.values.items():
        if len(labels) >= remaining:
            raise ValueError('too many value labels')
        _integer(number, _U64)
        if not limit or number & ~limit or number in labels:
            raise ValueError('invalid or duplicate label key')
        _name(label)
        labels[number] = label
    # The native validator requires strictly increasing unsigned keys.
    return replace(f, values=MappingProxyType(dict(sorted(labels.items()))))


def normalize_spec(spec: ProtocolSpec, existing: Sequence[ProtocolSpec]) -> ProtocolSpec:
    """Copy startup metadata; only callable identities are deliberately retained."""
    _exact(spec, ProtocolSpec)
    _name(spec.name)
    _name(spec.short_name)
    _identifier(spec.filter)
    if len(spec.filter) < 2 or spec.filter in _RESERVED:
        raise ValueError('short or reserved protocol filter')
    if not callable(spec.dissect) or spec.setup is not None and not callable(spec.setup):
        raise TypeError('expected dissect and optional setup callbacks')
    _exact(spec.stateful, bool)
    _exact(spec.cache, CachePolicy)
    _exact(spec.cache.enabled, bool)
    for limit in spec.cache.max_entries, spec.cache.max_bytes:
        _integer(limit, _I64, int(spec.cache.enabled))

    fields = []
    remaining = MAX_FIELDS
    ids = set()
    prefix = spec.filter + '.'
    for f in _sequence(spec.fields, MAX_FIELDS):
        copied = _field(f, prefix, remaining)
        _unique(ids, copied.id, 'field ID')
        remaining -= len(copied.values)
        fields.append(copied)
    bindings = _sequence(spec.bindings, MAX_FIELDS)
    for b in bindings:
        _binding(b)
    tables = _sequence(spec.tables, MAX_TABLES)
    for t in tables:
        _exact(t, TableSpec)
        _identifier(t.table)
        _name(t.name)
        _exact(t.kind, BindingKind)
        if t.kind == BindingKind.DECODE_AS:
            raise ValueError('table requires a selector type')
    heuristics = _sequence(spec.heuristics, MAX_HEURISTICS)
    for h in heuristics:
        _exact(h, HeuristicBinding)
        _identifier(h.name)
        _identifier(h.parent)
        _exact(h.enabled, bool)
        if not callable(h.match):
            raise TypeError('missing match callback')
    preferences = _sequence(spec.preferences, MAX_PREFERENCES)
    names = set()
    for p in preferences:
        _exact(p, PreferenceSpec)
        _identifier(p.name)
        if '-' in p.name or p.name.startswith((prefix, spec.filter + '_')):
            raise ValueError('invalid local preference name')
        _unique(names, p.name, 'preference')
        _name(p.title)
        validate_text(p.description)
        validate_preference(p, p.default)

    normalized = replace(spec, fields=tuple(fields), cache=replace(spec.cache),
                         bindings=tuple(map(replace, bindings)), tables=tuple(map(replace, tables)),
                         heuristics=tuple(map(replace, heuristics)),
                         preferences=tuple(map(replace, preferences)))
    validate_registry((*existing, normalized))
    return normalized


def validate_registry(specs: Sequence[ProtocolSpec]) -> None:
    """Check shared namespaces across normalized descriptors, in either order."""
    if not 1 <= len(specs) <= MAX_PROTOCOLS:
        raise ValueError('invalid protocol count')
    names, shorts, filters, heuristics = set(), set(), set(), set()
    tables, kinds, selectors = set(), {}, set()
    for spec in specs:
        _unique(names, spec.name, 'protocol name')
        _unique(shorts, spec.short_name, 'protocol short name')
        _unique(filters, spec.filter, 'filter')
        for f in spec.fields:
            _unique(filters, f.filter, 'filter')
        for h in spec.heuristics:
            _unique(heuristics, h.name, 'heuristic')
        for t in spec.tables:
            _unique(tables, t.table, 'table')
            if kinds.setdefault(t.table, t.kind) != t.kind:
                raise ValueError('conflicting table declaration')
        if len(tables) > MAX_TABLES or len(heuristics) > MAX_HEURISTICS:
            raise ValueError('bundle table or heuristic limit exceeded')
        decode_as = set()
        for b in spec.bindings:
            if b.kind == BindingKind.DECODE_AS:
                _unique(decode_as, b.table, 'Decode As binding')
            else:
                if kinds.setdefault(b.table, b.kind) != b.kind:
                    raise ValueError('conflicting selector types')
                _unique(selectors, b, 'binding')
        for p in spec.preferences:
            if p.kind == PreferenceKind.PORT and p.default:
                if kinds.setdefault(p.table, BindingKind.UINT) != BindingKind.UINT:
                    raise ValueError('conflicting port selector type')
                _unique(selectors, Binding(p.table, uint=p.default), 'port binding')


def _value(t: F, f: ResultField, data: bytes) -> tuple[int, int, bytes, int]:
    v = f.value
    _integer(f.bit_offset, 7)
    _integer(f.bit_length, 64)
    _exact(f.message, str)
    if t != F.EXPERT and f.message:
        raise ValueError('unexpected expert message')
    if t == F.BITS:
        if v is not None or not f.bit_length or f.length != (f.bit_offset + f.bit_length + 7) // 8:
            raise ValueError('invalid bit range')
    elif f.bit_offset or f.bit_length:
        raise ValueError('unexpected bit range')
    elif t == F.EXPERT:
        if v is not None or f.generated or f.children:
            raise ValueError('expert items must be non-generated leaves without a value')
        if f.message:
            return int(t), 0, _name(f.message), 0
    elif v is None:
        if t in _WIDTH and f.length != _WIDTH[t] or t == F.TIME and f.length not in (4, 8):
            raise ValueError('incorrect wire width')
        if t == F.CSTRING:
            end = f.offset + f.length
            if not f.length or data.find(b'\0', f.offset, end) != end - 1:
                raise ValueError('C string requires exactly one terminating NUL')
    elif t == F.BOOL:
        _exact(v, bool)
        return int(t), int(v), b'', 0
    elif t in _UNSIGNED:
        _integer(v, (1 << (8 * _WIDTH[t])) - 1)
        return int(F.UINT64), v, b'', 0
    elif t in _SIGNED:
        bound = 1 << (8 * _WIDTH[t] - 1)
        _integer(v, bound - 1, -bound)
        return int(F.INT64), v & _U64, b'', 0
    elif t in (F.STRING, F.CSTRING):
        return int(F.STRING), 0, validate_text(v), 0
    elif t in (F.BYTES, F.IPV4, F.IPV6, F.MAC):
        _exact(v, bytes)
        if len(v) > MAX_STRING or t != F.BYTES and len(v) != _WIDTH[t]:
            raise ValueError('invalid explicit byte width')
        return int(t), 0, v, 0
    elif t in (F.FLOAT, F.DOUBLE):
        _exact(v, float)
        try:
            packed = struct.pack('>f' if t == F.FLOAT else '>d', v)
        except OverflowError as exc:
            raise ValueError('float out of range') from exc
        return int(t), int.from_bytes(packed, 'big'), b'', 0
    elif t == F.TIME:
        _exact(v, Timestamp)
        _integer(v.seconds, _I64, -_I64 - 1)
        _integer(v.nanos, 999999999)
        return int(t), v.seconds & _U64, b'', v.nanos
    else:
        raise ValueError('field cannot have an explicit value')
    return 0, 0, b'', 0


def _call(spec: ProtocolSpec, call: ChildCall, limit: int) -> tuple:
    _exact(call, ChildCall)
    _integer(call.offset, limit)
    _integer(call.length, limit - call.offset, 1)
    _exact(call.handle, str)
    if call.handle:
        _name(call.handle)
        if call.binding is not None:
            raise ValueError('ambiguous child call')
        return call.offset, call.length, call.handle, '', 0, 0, ''
    b = call.binding
    _binding(b)
    if b.kind == BindingKind.DECODE_AS or any(
        t.table == b.table and t.kind != b.kind for t in spec.tables
    ):
        raise ValueError('invalid child table selector')
    return call.offset, call.length, '', b.table, int(b.kind), b.uint, b.string


def validate_result(spec: ProtocolSpec, packet: Packet, result: Result,
                    slots: dict[int, int]) -> tuple | None:
    """Atomically pack a callback result for the native bridge, or decline."""
    _exact(result, Result)
    _exact(result.accepted, bool)
    if not result.accepted:
        return None
    limit = packet.captured_length
    _integer(limit, MAX_PAYLOAD)
    _integer(result.consumed, limit, 1)
    validate_text(result.protocol)
    validate_text(result.info)
    offset, length = result.desegment_offset, result.desegment_length
    _integer(offset, limit - 1)
    room = MAX_PAYLOAD - (limit - offset)
    _integer(length, room, ONE_MORE_SEGMENT)
    if length:
        if not (room and packet.can_desegment and packet.reported_length == result.consumed == limit):
            raise ValueError('invalid TCP desegmentation request')
        limit = offset
    elif offset:
        raise ValueError('TCP offset without request')
    calls = tuple(_call(spec, c, limit) for c in _sequence(result.calls, MAX_CALLS))
    items = []

    def walk(nodes, depth: int, remaining: int) -> int:
        # Charge siblings before descending, including repeated aliases and cycles.
        remaining -= len(nodes)
        for f in nodes:
            _exact(f, ResultField)
            _integer(f.id, _U32)
            slot = slots.get(f.id)
            if slot is None:
                raise ValueError('unknown field ID')
            _integer(f.offset, limit)
            _integer(f.length, limit - f.offset)
            _exact(f.generated, bool)
            children = _sequence(f.children, remaining if depth < MAX_DEPTH else 0)
            kind, number, data, nanos = _value(spec.fields[slot].type, f, packet.data)
            items.append((slot, f.offset, f.length, depth, kind, number, data, nanos,
                          f.bit_offset, f.bit_length, f.generated))
            if children:
                remaining = walk(children, depth + 1, remaining)
        return remaining

    try:
        walk(_sequence(result.fields, MAX_FIELDS if limit else 0), 1, MAX_FIELDS)
    finally:
        # Break the recursive closure immediately; it holds the packet and batch.
        del walk
    return (result.consumed, result.protocol or spec.short_name, result.info, offset,
            length, tuple(items), calls)
