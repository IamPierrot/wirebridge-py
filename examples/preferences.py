"""Combine a fixed port, configurable ports and an optional UDP heuristic."""

import wirebridge as wb


def match(packet: wb.Packet) -> bool:
    return packet.preferences["detect"] and packet.data == b"WBh"


def dissect(packet: wb.Packet) -> wb.Result:
    prefs = packet.preferences
    info = f"{prefs['label']} {prefs['limit']} {str(prefs['detect']).lower()} {prefs['port']}"
    return wb.Result(accepted=True, consumed=len(packet.data), info=info)


wb.register(wb.ProtocolSpec(
    "WireBridge Preferences", "WBPREFS", "wbprefs", dissect,
    preferences=[
        wb.PreferenceSpec("port", "UDP port", wb.PreferenceKind.PORT, 49003, table="udp.port"),
        wb.PreferenceSpec("tcp_port", "TCP port", wb.PreferenceKind.PORT, 49021, table="tcp.port"),
        wb.PreferenceSpec("sctp_port", "SCTP port", wb.PreferenceKind.PORT, 49022, table="sctp.port"),
        wb.PreferenceSpec("detect", "Detect marker", wb.PreferenceKind.BOOL, False),
        wb.PreferenceSpec("limit", "Limit", wb.PreferenceKind.UINT, 7),
        wb.PreferenceSpec("label", "Label", wb.PreferenceKind.STRING, "default"),
    ],
    bindings=[wb.Binding("udp.port", uint=49002)],
    heuristics=[wb.HeuristicBinding("udp", "wbprefs_udp", match)],
    cache=wb.CachePolicy(enabled=True, max_entries=16, max_bytes=8192),
))
