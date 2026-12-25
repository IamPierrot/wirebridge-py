"""Dispatch META payloads through named handles and numeric and string tables."""

import wirebridge as wb

NUMBER = wb.Binding("wbparent.number", uint=0xFEDCBA98)
NAME = wb.Binding("wbparent.name", wb.BindingKind.STRING, string="E/T")
PORT = wb.Binding("udp.port", uint=49006)
MEDIA = wb.Binding("media_type", wb.BindingKind.STRING, string="application/x-wb-child")


def leaf(packet: wb.Packet) -> wb.Result:
    if len(packet.data) != 1 or packet.reported_length != 1:
        return wb.Result()
    # A string lookup inherits the enclosing numeric selector.
    if (packet.selector, packet.string_selector) not in (
        (NUMBER.uint, NAME.string), (PORT.uint, ""), (49005, MEDIA.string),
    ):
        return wb.Result()
    return wb.Result(accepted=True, consumed=1, info=packet.string_selector,
                     fields=[wb.ResultField(1, 0, 1)])


def numeric(packet: wb.Packet) -> wb.Result:
    if packet.selector != NUMBER.uint or packet.data != b"ET" or packet.reported_length != 2:
        return wb.Result()
    return wb.Result(accepted=True, consumed=2, fields=[wb.ResultField(1, 0, 2)],
                     calls=[wb.ChildCall(1, 1, binding=NAME)])


def parent(packet: wb.Packet) -> wb.Result:
    if packet.data != b"META":
        return wb.Result()
    return wb.Result(
        accepted=True, consumed=4, info="parent", fields=[wb.ResultField(1, 0, 1)],
        calls=[
            wb.ChildCall(1, 2, handle="data"),
            wb.ChildCall(1, 2, binding=NUMBER),
            wb.ChildCall(0, 1, binding=wb.Binding("wbparent.name", wb.BindingKind.STRING, string="e/t")),
            wb.ChildCall(0, 1, binding=PORT),
            wb.ChildCall(3, 1, binding=MEDIA),
            wb.ChildCall(0, 1, handle="wbleaf"),
        ],
    )


# Custom tables need to exist by handoff, not at leaf registration.
wb.register(wb.ProtocolSpec(
    "WireBridge child leaf", "WBLEAF", "wbleaf", leaf,
    bindings=[NAME, PORT, MEDIA],
    fields=[wb.FieldSpec(1, "Byte", "wbleaf.byte", wb.FieldType.UINT8)],
))
wb.register(wb.ProtocolSpec(
    "WireBridge numeric child", "WBNUM", "wbnum", numeric,
    bindings=[NUMBER],
    fields=[wb.FieldSpec(1, "Body", "wbnum.body", wb.FieldType.STRING)],
))
wb.register(wb.ProtocolSpec(
    "WireBridge child parent", "WBPARENT", "wbparent", parent,
    bindings=[wb.Binding("udp.port", uint=49005)],
    tables=[wb.TableSpec(NUMBER.table, "Child number"),
            wb.TableSpec(NAME.table, "Child name", wb.BindingKind.STRING)],
    fields=[wb.FieldSpec(1, "Tag", "wbparent.tag", wb.FieldType.UINT8)],
))
