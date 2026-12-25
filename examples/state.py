"""Track accepted UDP markers across a capture, conversation and frame."""

import wirebridge as wb


def dissect(packet: wb.Packet) -> wb.Result:
    state = packet.state
    counts = []
    for scope in (wb.StateScope.CAPTURE, wb.StateScope.CONVERSATION, wb.StateScope.FRAME):
        count = int(state.get(scope, "count") or b"0") + 1
        state.set(scope, "count", str(count).encode())
        counts.append(state.get(scope, "count"))

    if len(packet.data) != 1 or packet.data[0] == 0:
        return wb.Result()  # All three staged increments roll back.

    saved = state.saved_frame("count")
    if saved is not None and saved != counts[-1]:
        raise ValueError("frame count changed on replay")
    info = (f"{b'/'.join(counts).decode()} visited={packet.visited} "
            f"replay={state.replay} saved={saved is not None}")
    return wb.Result(accepted=True, consumed=1, info=info.lower())


wb.register(wb.ProtocolSpec(
    "WireBridge State", "WBSTATE", "wbstate", dissect,
    bindings=[wb.Binding("udp.port", uint=49064)],
    stateful=True,
))
