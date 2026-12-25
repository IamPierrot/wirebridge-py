"""Interpret the nested example's UDP payload as wire and explicit values instead."""

import wirebridge as wb
from wirebridge import FieldSpec, FieldType, ResultField


def dissect(packet: wb.Packet) -> wb.Result:
    if len(packet.data) < 16:
        return wb.Result()
    generated = ResultField(17, 0, 0, generated=True, children=[
        ResultField(1, 0, 0, value=bytes([192, 0, 2, 1])),
        ResultField(2, 0, 0, value=bytes.fromhex('20010db8 00000000 00000000 00000001')),
        ResultField(3, 0, 0, value=bytes.fromhex('020102030405')),
        ResultField(4, 0, 0, value=1.25), ResultField(5, 0, 0, value=-2.5),
        ResultField(6, 0, 0, value=wb.Timestamp(946684800, 123456789)),
        ResultField(9, 0, 0, value=0), ResultField(9, 0, 0, value=0x700),
        ResultField(10, 0, 0, value=False), ResultField(10, 0, 0, value=True),
        ResultField(11, 0, 0, value=1 << 50), ResultField(12, 0, 0, value=-42, generated=True),
        ResultField(13, 0, 0, value=-1 << 48), ResultField(14, 0, 0, value='derived π'),
        ResultField(15, 0, 0, value='without NUL'), ResultField(16, 1, 1, value=b'\x00\x01\xff'),
        ResultField(19, 0, 0, value=255), ResultField(20, 0, 0, value=(1 << 32) - 1),
        ResultField(21, 0, 0, value=-128), ResultField(22, 0, 0, value=-32768),
    ])
    return wb.Result(accepted=True, consumed=len(packet.data), fields=[
        ResultField(1, 0, 4), ResultField(2, 0, 16), ResultField(3, 0, 6),
        ResultField(4, 3, 4), ResultField(5, 7, 8), ResultField(6, 0, 4),
        ResultField(7, 0, 2, bit_offset=5, bit_length=8),
        ResultField(9, 0, 2, children=[ResultField(8, 1, 1, message='Bad mode: 100% %s')]),
        ResultField(10, 0, 1), ResultField(18, 0, 0), generated,
    ])


wb.register(wb.ProtocolSpec(
    'WireBridge field coverage', 'WBF', 'wbf', dissect,
    bindings=[wb.Binding('udp.port', uint=49001)],
    fields=[
        FieldSpec(1, 'IPv4', 'wbf.ipv4', FieldType.IPV4),
        FieldSpec(2, 'IPv6', 'wbf.ipv6', FieldType.IPV6),
        FieldSpec(3, 'MAC', 'wbf.mac', FieldType.MAC),
        FieldSpec(4, 'Single', 'wbf.single', FieldType.FLOAT, encoding=wb.Encoding.LITTLE_ENDIAN),
        FieldSpec(5, 'Double', 'wbf.double', FieldType.DOUBLE),
        FieldSpec(6, 'Timestamp', 'wbf.time', FieldType.TIME),
        FieldSpec(7, 'Crossing', 'wbf.bits', FieldType.BITS, values={225: 'Handoff'}),
        FieldSpec(8, 'Reason', 'wbf.warning', FieldType.EXPERT,
                  group=wb.ExpertGroup.PROTOCOL, severity=wb.ExpertSeverity.WARN),
        FieldSpec(9, 'Mode', 'wbf.mode', FieldType.UINT16, bitmask=0xf00,
                  encoding=wb.Encoding.LITTLE_ENDIAN, values={9: 'Busy', 0: 'Idle'}),
        FieldSpec(10, 'Flag', 'wbf.flag', FieldType.BOOL, bitmask=4),
        FieldSpec(11, 'Wide', 'wbf.wide', FieldType.UINT64, values={1 << 50: 'Large'}),
        FieldSpec(12, 'Count', 'wbf.count', FieldType.INT32),
        FieldSpec(13, 'Delta', 'wbf.delta', FieldType.INT64),
        FieldSpec(14, 'Label', 'wbf.label', FieldType.STRING),
        FieldSpec(15, 'C string', 'wbf.cstring', FieldType.CSTRING),
        FieldSpec(16, 'Bytes', 'wbf.bytes', FieldType.BYTES),
        FieldSpec(17, 'Generated', 'wbf.generated', FieldType.NONE),
        FieldSpec(18, 'Sequence gap', 'wbf.gap', FieldType.EXPERT,
                  group=wb.ExpertGroup.SEQUENCE, severity=wb.ExpertSeverity.NOTE),
        FieldSpec(19, 'Byte', 'wbf.u8', FieldType.UINT8),
        FieldSpec(20, 'Word', 'wbf.u32', FieldType.UINT32),
        FieldSpec(21, 'Signed byte', 'wbf.i8', FieldType.INT8),
        FieldSpec(22, 'Signed short', 'wbf.i16', FieldType.INT16),
    ],
))
