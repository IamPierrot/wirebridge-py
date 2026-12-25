"""A 46-byte record with repeated fields and mixed-endian numeric data."""

import wirebridge as wb
from wirebridge import Encoding, FieldSpec, FieldType, ResultField


def dissect(packet: wb.Packet) -> wb.Result:
    if len(packet.data) != 46 or packet.data[41] != 0:
        return wb.Result()
    # Even within a group, every offset is relative to the start of packet.data.
    numbers = ResultField(3, 2, 31, children=[
        ResultField(4, 2, 2), ResultField(5, 4, 4), ResultField(6, 8, 8),
        ResultField(7, 16, 1), ResultField(8, 17, 2), ResultField(9, 19, 4),
        ResultField(10, 23, 8), ResultField(11, 31, 1), ResultField(11, 32, 1),
    ])
    record = ResultField(1, 0, 46, children=[
        ResultField(2, 0, 1), ResultField(2, 1, 1), numbers,
        ResultField(12, 33, 2), ResultField(13, 35, 3),
        ResultField(14, 38, 4), ResultField(15, 42, 4),
    ])
    return wb.Result(accepted=True, consumed=46, protocol='RECORD', info='Nested record',
                     fields=[record])


wb.register(wb.ProtocolSpec(
    'WireBridge Record', 'WBNEST', 'wbnest', dissect,
    bindings=[wb.Binding('udp.port', uint=49001)],
    fields=[
        FieldSpec(1, 'Record', 'wbnest.record', FieldType.NONE),
        FieldSpec(2, 'Tag', 'wbnest.tag', FieldType.UINT8),
        FieldSpec(3, 'Numbers', 'wbnest.numbers', FieldType.NONE),
        FieldSpec(4, 'Unsigned 16', 'wbnest.u16', FieldType.UINT16, encoding=Encoding.LITTLE_ENDIAN),
        FieldSpec(5, 'Unsigned 32', 'wbnest.u32', FieldType.UINT32, encoding=Encoding.LITTLE_ENDIAN),
        FieldSpec(6, 'Unsigned 64', 'wbnest.u64', FieldType.UINT64, encoding=Encoding.LITTLE_ENDIAN),
        FieldSpec(7, 'Signed 8', 'wbnest.i8', FieldType.INT8),
        FieldSpec(8, 'Signed 16', 'wbnest.i16', FieldType.INT16, encoding=Encoding.LITTLE_ENDIAN),
        FieldSpec(9, 'Signed 32', 'wbnest.i32', FieldType.INT32, encoding=Encoding.LITTLE_ENDIAN),
        FieldSpec(10, 'Signed 64', 'wbnest.i64', FieldType.INT64, encoding=Encoding.BIG_ENDIAN),
        FieldSpec(11, 'Flag', 'wbnest.flag', FieldType.BOOL),
        FieldSpec(12, 'Status', 'wbnest.status', FieldType.STRING, encoding=Encoding.ASCII),
        FieldSpec(13, 'Label', 'wbnest.label', FieldType.STRING, encoding=Encoding.UTF8),
        FieldSpec(14, 'Name', 'wbnest.name', FieldType.CSTRING, encoding=Encoding.ASCII),
        FieldSpec(15, 'Blob', 'wbnest.blob', FieldType.BYTES, blurb='Opaque trailer'),
    ],
))
