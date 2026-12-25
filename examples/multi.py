"""Two protocols sharing field ID 1 and the same heuristic parent."""

import wirebridge as wb


def register(prefix: str, port: int, marker: bytes) -> None:
    def match(packet: wb.Packet) -> bool:
        return len(packet.data) == 2 and packet.data.startswith(marker)

    def dissect(packet: wb.Packet) -> wb.Result:
        if not match(packet):
            return wb.Result()
        return wb.Result(accepted=True, consumed=2, fields=[wb.ResultField(1, 1, 1)])

    wb.register(wb.ProtocolSpec(
        'WireBridge ' + prefix.upper(), prefix.upper(), prefix, dissect,
        fields=[wb.FieldSpec(1, 'Value', prefix + '.value', wb.FieldType.STRING,
                             encoding=wb.Encoding.ASCII)],
        bindings=[wb.Binding('udp.port', uint=port)],
        heuristics=[wb.HeuristicBinding('udp', prefix + '_udp', match)],
    ))


register('wba', 49003, b'A')
register('wbb', 49004, b'B')
