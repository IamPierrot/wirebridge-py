import wirebridge as wb


def match(packet):
    if packet.number == 8:
        raise KeyboardInterrupt('private-exception-detail')
    if packet.number == 9:
        return 'not a bool'
    return False


def dissect(packet):
    return wb.Result(accepted=True, consumed=len(packet.data), protocol='BROKEN')


wb.register(wb.ProtocolSpec(
    'WireBridge Match Probe', 'WBMATCH', 'wbmatch', dissect,
    heuristics=[wb.HeuristicBinding('udp', 'wbmatch_udp', match)],
))
