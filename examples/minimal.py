"""Recognize a packet without adding any fields."""

import wirebridge as wb


def dissect(packet: wb.Packet) -> wb.Result:
    if len(packet.data) < 13 or packet.data[0] != 0x2a:
        return wb.Result()
    return wb.Result(accepted=True, consumed=len(packet.data))


wb.register(wb.ProtocolSpec(
    'WireBridge Minimal', 'WBMINI', 'wbmini', dissect,
    bindings=[wb.Binding('udp.port', uint=9000)],
))
