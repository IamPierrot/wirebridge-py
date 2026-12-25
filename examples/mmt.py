"""Decode a big-endian MMT header on UDP port 9000."""

import wirebridge as wb


def dissect(packet: wb.Packet) -> wb.Result:
    if len(packet.data) < 13:
        return wb.Result()
    return wb.Result(
        accepted=True, consumed=len(packet.data), protocol='MMT', info=f'Type: {packet.data[0]}',
        fields=[wb.ResultField(1, 0, 1), wb.ResultField(2, 1, 4), wb.ResultField(3, 5, 8)],
    )


wb.register(wb.ProtocolSpec(
    'MMT Protocol', 'MMT', 'mmt', dissect,
    bindings=[wb.Binding('udp.port', uint=9000)],
    fields=[
        wb.FieldSpec(1, 'Type', 'mmt.type', wb.FieldType.UINT8, wb.Display.HEX),
        wb.FieldSpec(2, 'Connection ID', 'mmt.conn_id', wb.FieldType.UINT32,
                     wb.Display.HEX, wb.Encoding.BIG_ENDIAN),
        wb.FieldSpec(3, 'Packet Number', 'mmt.pkt_num', wb.FieldType.UINT64,
                     wb.Display.DECIMAL, wb.Encoding.BIG_ENDIAN),
    ],
))
