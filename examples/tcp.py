"""Decode a stream of text PDUs prefixed by two-byte big-endian lengths."""

import wirebridge as wb


def dissect(packet: wb.Packet) -> wb.Result:
    data = packet.data
    fields = []
    offset = 0
    while offset < len(data):
        need = wb.ONE_MORE_SEGMENT
        if len(data) - offset >= 2:
            size = int.from_bytes(data[offset:offset + 2], "big")
            end = offset + 2 + size
            if end <= len(data):
                fields.append(wb.ResultField(1, offset + 2, size))
                offset = end
                continue
            need = end - len(data)
        if packet.can_desegment:
            return wb.Result(accepted=True, consumed=len(data), fields=fields,
                             desegment_offset=offset, desegment_length=need)
        break
    return wb.Result(accepted=bool(fields), consumed=offset, fields=fields)


for name in ("wbtcp", "wbalternate"):
    bindings = [wb.Binding("tcp.port", wb.BindingKind.DECODE_AS)]
    if name == "wbtcp":
        bindings.append(wb.Binding("tcp.port", uint=49011))
    wb.register(wb.ProtocolSpec(
        f"WireBridge TCP {name}", f"Test {name}", name, dissect,
        bindings=bindings,
        fields=[wb.FieldSpec(1, "Message", f"{name}.message", wb.FieldType.STRING)],
    ))
