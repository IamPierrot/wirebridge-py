"""Detect three-byte messages by UDP port, HTTP media type or UDP heuristic."""

import wirebridge as wb


def match(packet: wb.Packet) -> bool:
    return len(packet.data) == 3 and packet.data.startswith(b'WB')


def dissect(packet: wb.Packet) -> wb.Result:
    if not match(packet):
        return wb.Result()
    return wb.Result(accepted=True, consumed=3, info='WireBridge message',
                     fields=[wb.ResultField(1, 2, 1)])


wb.register(wb.ProtocolSpec(
    'WireBridge Message', 'WBGUESS', 'wbguess', dissect,
    fields=[wb.FieldSpec(1, 'Code', 'wbguess.code', wb.FieldType.STRING, encoding=wb.Encoding.ASCII)],
    bindings=[
        wb.Binding('udp.port', uint=49002),
        wb.Binding('media_type', wb.BindingKind.STRING, string='application/x-wirebridge'),
    ],
    heuristics=[wb.HeuristicBinding('udp', 'wbguess_udp', match)],
    cache=wb.CachePolicy(enabled=True, max_entries=32, max_bytes=64 << 10),
))
