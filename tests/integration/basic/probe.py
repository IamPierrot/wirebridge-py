"""Real-host metadata and whole-batch rejection probes."""

import wirebridge as wb
from wirebridge import ResultField

setups = 0


def setup():
    global setups
    setups += 1


def malformed(op):
    # Prefix a valid field and columns to catch partial application.
    field = ResultField(1, 0, 1)
    fields = [field]
    consumed = 2
    info = 'BROKEN'
    match op:
        case 0:
            raise SystemExit('private-exception-detail')
        case 1:
            raise RuntimeError('private-exception-detail')
        case 2:
            consumed = 0
        case 3:
            consumed = 3
        case 4:
            field = ResultField(999, 0, 1)
        case 5:
            field = ResultField(1, -1, 1)
        case 6:
            field = ResultField(1, 1 << 80, 1)
        case 7:
            field = ResultField(1, 0, 2)
        case 8:
            field = ResultField(2, 0, 2)  # Missing NUL.
        case 9:
            for _ in range(32):
                field = ResultField(3, 0, 1, children=[field])
        case 10:
            fields *= 4096
        case 11:
            field = ResultField(3, 0, 1, children=[ResultField(1, 2, 1)])
        case 12:
            info = 'bad\x00column'
        case 13:
            return wb.Result(accepted=False, consumed=2, protocol='BROKEN', info=info, fields=fields)
        case 14:
            field = ResultField(1, 0, -1)
        case 15:
            field = ResultField(3, 0, 1)
            object.__setattr__(field, 'children', (field,))
    fields.append(field)
    return wb.Result(accepted=True, consumed=consumed, protocol='BROKEN', info=info, fields=fields)


def dissect(packet):
    if setups != 1 or not packet.data:
        return wb.Result()
    if packet.data[0] != ord('M'):
        return malformed(packet.data[0])
    info = (f'{packet.number} {packet.src} {packet.dst} {packet.has_ports} '
            f'{packet.src_port} {packet.dst_port} {packet.captured_length}/{packet.reported_length} '
            f'{packet.visited} {":".join(packet.layers)}')
    fields = [ResultField(1, 0, 1)] if packet.captured_length == packet.reported_length else []
    return wb.Result(accepted=True, consumed=len(packet.data), info=info, fields=fields)


wb.register(wb.ProtocolSpec(
    'WireBridge Probe', 'WBPROBE', 'wbprobe', dissect, setup=setup,
    fields=[
        wb.FieldSpec(1, 'Operation', 'wbprobe.op', wb.FieldType.UINT8),
        wb.FieldSpec(2, 'Text', 'wbprobe.text', wb.FieldType.CSTRING),
        wb.FieldSpec(3, 'Group', 'wbprobe.group', wb.FieldType.NONE),
    ],
    bindings=[wb.Binding('udp.port', uint=49005), wb.Binding('ethertype', uint=0x88b5)],
))
