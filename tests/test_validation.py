from dataclasses import replace
import random
import sys
import unittest

from wirebridge.model import (
    ONE_MORE_SEGMENT, Binding, BindingKind, CachePolicy, ChildCall, Display,
    Encoding, ExpertGroup, ExpertSeverity, FieldSpec, FieldType as F,
    HeuristicBinding, Packet, PreferenceKind as P, PreferenceSpec, ProtocolSpec,
    Result, ResultField, TableSpec, Timestamp,
)
from wirebridge.validation import (
    MAX_PAYLOAD, normalize_spec, validate_packet, validate_registry, validate_result,
)


def decline(packet):
    return Result()


BASE = ProtocolSpec('Sample', 'S', 'sample', decline)
OTHER = ProtocolSpec('Other', 'O', 'other', decline)
FIELD = FieldSpec(0, 'Value', 'sample.value', F.UINT8)
PORT = PreferenceSpec('port', 'Listen port', P.PORT, 9000, table='udp.port')
HEURISTIC = HeuristicBinding('udp', 'sample_udp', lambda p: False)
INVALID = (ValueError, TypeError)


class Registration(unittest.TestCase):
    def check_invalid(self, **options):
        with self.assertRaises(INVALID, msg=str(options)[:100]):
            normalize_spec(replace(BASE, **options), ())

    def test_snapshot(self):
        labels = {5: 'five', 1: 'one'}
        fields = [replace(FIELD, values=labels, bitmask=0x50)]
        bindings = [Binding('udp.port', uint=88)]
        spec = normalize_spec(replace(BASE, fields=fields, bindings=bindings), ())
        fields.clear()
        labels.clear()
        bindings.clear()
        self.assertIs(spec.dissect, decline)
        self.assertEqual(spec.bindings, (Binding('udp.port', uint=88),))
        self.assertEqual(list(spec.fields[0].values.items()), [(1, 'one'), (5, 'five')])
        with self.assertRaises(TypeError):
            spec.fields[0].values[2] = 'two'

    def test_names_and_limits(self):
        for name in ('x', '', 'bad.', 'bad..name', 'and', 'TRUE', 'no space', 'a\0b',
                     'x\ud800', '1test', 'a' * 4097, 'bitwise_and', 'nan'):
            self.check_invalid(filter=name)
        for name in (' ', 'é' * 2049, 'x\0', '\udfff', None):
            self.check_invalid(name=name)
        for cache in (CachePolicy(True, 0), CachePolicy(False, -1), CachePolicy(1)):
            self.check_invalid(cache=cache)
        self.check_invalid(setup=0)
        self.check_invalid(dissect=None)
        self.check_invalid(fields=[FIELD] * 4097)
        self.check_invalid(bindings=[Binding('udp.port')] * 4097)
        self.check_invalid(fields=(FIELD, replace(FIELD, filter='sample.other')))
        self.check_invalid(fields=(FIELD, replace(FIELD, id=1)))
        self.check_invalid(heuristics=[HEURISTIC, HEURISTIC])
        self.check_invalid(heuristics=[replace(HEURISTIC, match=False)])
        self.check_invalid(heuristics=[replace(HEURISTIC, enabled=0)])
        self.check_invalid(tables=[TableSpec('foo', 'Foo', BindingKind.DECODE_AS)])
        self.check_invalid(fields=[replace(FIELD, type=F.UINT64,
                                           values=dict.fromkeys(range(4097), 'x'))])

    def test_incompatible_field_options(self):
        for options in (
            {'id': -1}, {'id': True}, {'id': 2**32}, {'filter': 'other.name'},
            {'filter': 'sample..name'}, {'type': 2}, {'encoding': Display.NONE},
            {'encoding': Encoding.UTF8}, {'type': F.STRING, 'encoding': Encoding.BIG_ENDIAN},
            {'type': F.INT32, 'display': Display.HEX}, {'type': F.BOOL, 'display': Display.HEX},
            {'type': F.BITS, 'bitmask': 1}, {'type': F.BITS, 'encoding': Encoding.LITTLE_ENDIAN},
            {'type': F.BOOL, 'values': {0: 'no'}}, {'type': F.BOOL, 'bitmask': 256},
            {'bitmask': 256}, {'bitmask': 0x50, 'values': {2: 'hole'}},
            {'values': {256: 'overflow'}}, {'values': {0: ' '}}, {'values': {True: 'bool'}},
            {'values': [(0, 'zero')]}, {'type': F.EXPERT}, {'group': ExpertGroup.PROTOCOL},
            {'type': F.EXPERT, 'group': ExpertGroup.CHECKSUM,
             'severity': ExpertSeverity.ERROR, 'blurb': 'extra'},
        ):
            self.check_invalid(fields=[replace(FIELD, **options)])

    def test_bindings_and_preferences(self):
        for b in (Binding('udp.port', uint=65536), Binding('ip.proto', uint=256),
                  Binding('custom', uint=2**32), Binding('media_type'), Binding('bad key'),
                  Binding('abc', 0), Binding('abc', uint=True), Binding('tcp.port', string='a'),
                  Binding('udp.port', BindingKind.STRING, string='s'),
                  Binding('abc', BindingKind.STRING, string=' '),
                  Binding('abc', BindingKind.DECODE_AS, 1)):
            self.check_invalid(bindings=[b])
        for p in (replace(PORT, default=-1), replace(PORT, default=65536),
                  replace(PORT, name='sample_port'), replace(PORT, name='sample.port'),
                  replace(PORT, name='bad-key'), replace(PORT, table='ip.proto'),
                  PreferenceSpec('x', 'X', P.STRING, 'x\0'), PreferenceSpec('x', 'X', P.UINT, True),
                  PreferenceSpec('x', 'X', P.UINT, 2**32), PreferenceSpec('x', 'X', P.BOOL, 1)):
            self.check_invalid(preferences=[p])
        self.check_invalid(preferences=[PORT, PORT])
        self.check_invalid(preferences=[PORT], bindings=[Binding('udp.port', uint=9000)])
        self.check_invalid(bindings=[Binding('abc', BindingKind.DECODE_AS)] * 2)

    def test_shared_namespaces_in_both_orders(self):
        table = TableSpec('sample.kind', 'Kind', BindingKind.STRING)
        left = normalize_spec(replace(BASE, fields=[FIELD], preferences=[PORT],
                                      heuristics=[HEURISTIC], tables=[table]), ())
        for right in (replace(OTHER, name=BASE.name), replace(OTHER, short_name=BASE.short_name),
                      replace(OTHER, filter=FIELD.filter), replace(OTHER, tables=[table]),
                      replace(OTHER, bindings=[Binding(table.table, uint=1)]),
                      replace(OTHER, bindings=[Binding('udp.port', uint=9000)]),
                      replace(OTHER, heuristics=[replace(HEURISTIC, parent='tcp')]),
                      replace(OTHER, tables=[TableSpec(f'other.t{i}', 'T') for i in range(32)]),
                      replace(OTHER, heuristics=[replace(HEURISTIC, name=f'h{i}') for i in range(16)])):
            with self.assertRaises(ValueError):
                normalize_spec(right, [left])
            with self.assertRaises(ValueError):
                normalize_spec(left, [normalize_spec(right, ())])
        decode = Binding('udp.port', BindingKind.DECODE_AS)
        second = normalize_spec(replace(OTHER, bindings=[decode, Binding(
            table.table, BindingKind.STRING, string='Hi')]), [replace(left, bindings=[decode])])
        self.assertEqual(second.bindings[1].string, 'Hi')
        with self.assertRaises(ValueError):
            validate_registry([BASE] * 65)


class Results(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fields = [FieldSpec(100 + int(t), t.name, 'sample.' + t.name.lower(), t) for t in F]
        fields[-1] = replace(fields[-1], group=ExpertGroup.MALFORMED, severity=ExpertSeverity.WARN)
        cls.spec = normalize_spec(replace(BASE, fields=fields), ())
        cls.slots = {f.id: i for i, f in enumerate(fields)}
        cls.packet = Packet(b'abc\0' + bytes(16))

    def pack(self, fields=(), packet=None, **options):
        result = replace(Result(True, 20, fields=fields), **options)
        return validate_result(self.spec, packet or self.packet, result, self.slots)

    def test_packet_metadata(self):
        layers, prefs = ['udp'], {'port': 80}
        packet = Packet(b'abc', layers=layers, preferences=prefs)
        layers.clear()
        prefs.clear()
        self.assertEqual((packet.layers, packet.reported_length, packet.preferences['port']),
                         (('udp',), 3, 80))
        for changes in ({'src': 'x\0'}, {'layers': ('x',) * 257}, {'string_selector': '\ud800'},
                        {'reported_length': 4, 'can_desegment': True}, {'visited': 1},
                        {'selector': -1}, {'data': bytearray()}, {'protocol_layer': 256}):
            with self.assertRaises(INVALID):
                validate_packet(replace(packet, **changes))

    def test_decline_and_columns(self):
        self.assertIsNone(self.pack(accepted=False, consumed=-1, info='x\0'))
        self.assertEqual(self.pack(consumed=1), (1, 'S', '', 0, 0, (), ()))
        for changes in ({'consumed': 0}, {'consumed': 21}, {'consumed': True}, {'accepted': 1},
                        {'protocol': '\ud800'}, {'info': 'é' * 2049}, {'info': 'x\0'}):
            with self.assertRaises(INVALID):
                self.pack(**changes)

    def test_tree_preorder_and_absolute_offsets(self):
        leaf = ResultField(102, 19, 1)
        group = ResultField(100, 20, 0, [leaf, leaf])
        items = self.pack([group, leaf], consumed=1)[5]
        self.assertEqual([item[:4] for item in items],
                         [(0, 20, 0, 1), (2, 19, 1, 2), (2, 19, 1, 2), (2, 19, 1, 1)])
        for f in (replace(leaf, id=999), replace(leaf, offset=-1), replace(leaf, offset=20),
                  replace(leaf, length=-1), replace(leaf, generated=1), replace(leaf, bit_offset=1),
                  replace(leaf, message='invalid'), replace(group, value=0)):
            with self.assertRaises(INVALID):
                self.pack([leaf, f])

    def test_widths_and_wire_strings(self):
        for t, size in ((F.BOOL, 1), (F.UINT8, 1), (F.INT8, 1), (F.UINT16, 2), (F.INT16, 2),
                        (F.UINT32, 4), (F.INT32, 4), (F.UINT64, 8), (F.INT64, 8), (F.IPV4, 4),
                        (F.IPV6, 16), (F.MAC, 6), (F.FLOAT, 4), (F.DOUBLE, 8), (F.TIME, 4),
                        (F.TIME, 8), (F.CSTRING, 4)):
            item = ResultField(100 + t, 0, size)
            self.assertEqual(self.pack([item])[5][0][4], 0)
            for length in (0, size + 1):
                with self.assertRaises(ValueError):
                    self.pack([replace(item, length=length)])
        for t in (F.STRING, F.NONE, F.BYTES):
            self.assertEqual(self.pack([ResultField(100 + t, 20, 0)])[5][0][1:3], (20, 0))

    def test_explicit_packing(self):
        for t, v, kind, number, data, nanos in (
            (F.BOOL, True, F.BOOL, 1, b'', 0), (F.INT8, -1, F.INT64, 2**64 - 1, b'', 0),
            (F.UINT64, 2**64 - 1, F.UINT64, 2**64 - 1, b'', 0),
            (F.CSTRING, 'é', F.STRING, 0, b'\xc3\xa9', 0), (F.STRING, '', F.STRING, 0, b'', 0),
            (F.BYTES, b'a\0', F.BYTES, 0, b'a\0', 0), (F.MAC, b'abcdef', F.MAC, 0, b'abcdef', 0),
            (F.IPV4, b'abcd', F.IPV4, 0, b'abcd', 0), (F.IPV6, bytes(16), F.IPV6, 0, bytes(16), 0),
            (F.FLOAT, 1.0, F.FLOAT, 0x3f800000, b'', 0),
            (F.DOUBLE, -0.0, F.DOUBLE, 1 << 63, b'', 0),
            (F.TIME, Timestamp(-2, 123), F.TIME, 2**64 - 2, b'', 123),
        ):
            item = self.pack([ResultField(100 + t, 20, 0, value=v, generated=True)])[5][0]
            self.assertEqual(item[4:], (kind, number, data, nanos, 0, 0, True))
        for t, v in ((F.BOOL, 1), (F.INT8, True), (F.STRING, b'abc'), (F.CSTRING, 'a\0'),
                     (F.BYTES, bytes(4097)), (F.IPV4, b'too long'), (F.MAC, 'abcdef'),
                     (F.FLOAT, 1e100), (F.DOUBLE, 0), (F.TIME, Timestamp(1, 10**9)),
                     (F.TIME, Timestamp(2**63)), (F.TIME, 3), (F.BITS, 1)):
            with self.assertRaises(INVALID):
                self.pack([ResultField(100 + t, 0, 0, value=v)])

    def test_bits_and_expert(self):
        bits = ResultField(119, 0, 9, bit_offset=7, bit_length=64)
        expert = ResultField(120, 0, 0, message='bad header')
        items = self.pack([bits, expert, replace(expert, message='')])[5]
        self.assertEqual(items[0][8:10], (7, 64))
        self.assertEqual(items[1][4:7], (20, 0, b'bad header'))
        self.assertEqual(items[2][4], 0)
        for bad in (replace(bits, length=8), replace(bits, bit_offset=8), replace(bits, bit_length=65),
                    replace(bits, value=2), replace(expert, message=' '), replace(expert, children=[bits]),
                    replace(expert, generated=True), replace(expert, value='bad')):
            with self.assertRaises(INVALID):
                self.pack([bad])

    def test_calls_and_tcp_prefix(self):
        packet = replace(self.packet, can_desegment=True)
        calls = [ChildCall(0, 1, 'data'), ChildCall(1, 2, binding=Binding('udp.port', uint=9)),
                 ChildCall(3, 1, binding=Binding('media_type', BindingKind.STRING, string='a/b'))]
        args = dict(packet=packet, desegment_offset=4, desegment_length=ONE_MORE_SEGMENT)
        self.assertEqual(self.pack([ResultField(104, 0, 4)], calls=calls, **args)[6], (
            (0, 1, 'data', '', 0, 0, ''), (1, 2, '', 'udp.port', 0, 9, ''),
            (3, 1, '', 'media_type', 1, 0, 'a/b')))
        for call in (ChildCall(4, 1, 'data'), ChildCall(1, 0, 'data'), ChildCall(0, 1),
                     ChildCall(0, 1, 'data', Binding('x')), ChildCall(0, 1, ' '),
                     ChildCall(0, 1, binding=Binding('x', BindingKind.DECODE_AS))):
            with self.assertRaises(INVALID):
                self.pack(calls=[call], **args)
        for changes in ({'consumed': 19}, {'desegment_length': -2}, {'desegment_length': 0},
                        {'packet': self.packet}, {'desegment_length': MAX_PAYLOAD},
                        {'fields': [ResultField(102, 4, 1)]}, {'calls': calls * 11},
                        {'desegment_offset': 0, 'fields': [ResultField(100, 0, 0)]}):
            with self.assertRaises(INVALID):
                self.pack(**(args | changes))
        self.assertEqual(self.pack(packet=packet, desegment_length=10)[3:5], (0, 10))

    def test_validation_releases_packet_without_waiting_for_gc(self):
        packet = Packet(bytes(512))
        baseline = sys.getrefcount(packet)
        self.pack([ResultField(100, 0, 1)], packet)
        self.assertEqual(sys.getrefcount(packet), baseline)
        with self.assertRaises(ValueError):
            self.pack([ResultField(100, 0, 513)], packet)
        self.assertEqual(sys.getrefcount(packet), baseline)

    def test_recursive_and_alias_limits(self):
        children = []
        cycle = ResultField(100, 0, 0, children)
        children.append(cycle)
        leaf = ResultField(100, 0, 0)
        node = leaf
        for _ in range(31):
            node = replace(leaf, children=[node])
        self.assertEqual(self.pack([node])[5][-1][3], 32)
        self.assertEqual(len(self.pack([leaf] * 4096)[5]), 4096)
        for nodes in ([cycle], [replace(leaf, children=[node])], [leaf] * 4097,
                      [replace(leaf, children=[leaf] * 4095), leaf]):
            with self.assertRaises(ValueError):
                self.pack(nodes)

    def test_payload_edges(self):
        with self.assertRaises(ValueError):
            self.pack(packet=Packet(b''))
        full = Packet(bytes(MAX_PAYLOAD), can_desegment=True)
        self.assertEqual(self.pack(packet=full, consumed=MAX_PAYLOAD)[0], MAX_PAYLOAD)
        with self.assertRaises(ValueError):
            self.pack(packet=full, consumed=MAX_PAYLOAD, desegment_length=ONE_MORE_SEGMENT)
        with self.assertRaises(ValueError):
            validate_packet(Packet(bytes(MAX_PAYLOAD + 1)))

    def test_seeded_integer_and_range_fuzz(self):
        rng = random.Random(0xB17)
        for _ in range(2048):
            width = rng.choice((8, 16, 32, 64))
            signed = rng.choice((False, True))
            t = F[('INT' if signed else 'UINT') + str(width)]
            lo = -(1 << (width - 1)) if signed else 0
            hi = lo + (1 << width) - 1
            v = rng.choice((lo - 1, lo, hi, hi + 1, rng.randint(lo, hi)))
            start, count = rng.randint(-2, 21), rng.randint(-1, 10)
            item = ResultField(100 + t, start, count, value=v)
            if lo <= v <= hi and start >= 0 and count >= 0 and start + count <= 20:
                self.assertEqual(self.pack([item])[5][0][5], v % (1 << 64))
            else:
                with self.assertRaises(ValueError):
                    self.pack([item])
