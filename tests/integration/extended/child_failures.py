"""Exercise native child failure paths without adding test modes to the examples."""

import os

import wirebridge as wb

MODE = os.environ["WB_TEST_CHILD"]
NUMBER = wb.Binding("wbparent.number", uint=0xFEDCBA98)
BAD = (
    wb.ChildCall(0, 1, handle="wb_missing_handle"),
    wb.ChildCall(0, 1, binding=wb.Binding("wb_missing_table")),
    wb.ChildCall(0, 1, binding=wb.Binding("wbparent.name", uint=1)),
    wb.ChildCall(0, 1, binding=wb.Binding(NUMBER.table, wb.BindingKind.STRING, string="x")),
)


def parent(packet):
    if packet.number == 15 and MODE in ("cycle", "fanout"):
        calls = [wb.ChildCall(0, len(packet.data), handle="wbparent")] * (2 if MODE == "fanout" else 1)
    elif packet.number == 15 and MODE == "exception":
        calls = [wb.ChildCall(0, 1, handle="udp"), wb.ChildCall(0, 1, handle="data")]
    elif packet.number == 16 and MODE == "invalid":
        calls = [wb.ChildCall(0, packet.reported_length, handle="data")]
    elif 19 <= packet.number <= 22 and MODE == "invalid":
        calls = [wb.ChildCall(0, 1, handle="data"), BAD[packet.data[0]]]
    elif packet.data == b"META":
        calls = [wb.ChildCall(1, 2, handle="data"), wb.ChildCall(1, 2, binding=NUMBER)]
    else:
        return wb.Result()
    return wb.Result(accepted=True, consumed=len(packet.data), info="parent",
                     fields=[wb.ResultField(1, 0, 1)], calls=calls)


def numeric(packet):
    return wb.Result(accepted=True, consumed=2, fields=[wb.ResultField(1, 0, 2)])


wb.register(wb.ProtocolSpec(
    "WireBridge numeric child", "WBNUM", "wbnum", numeric,
    bindings=[NUMBER], fields=[wb.FieldSpec(1, "Body", "wbnum.body", wb.FieldType.STRING)],
))
wb.register(wb.ProtocolSpec(
    "WireBridge child parent", "WBPARENT", "wbparent", parent,
    bindings=[wb.Binding("udp.port", uint=49005)],
    tables=[wb.TableSpec("udp.port" if MODE == "collision" else NUMBER.table, "Child number"),
            wb.TableSpec("wbparent.name", "Child name", wb.BindingKind.STRING)],
    fields=[wb.FieldSpec(1, "Tag", "wbparent.tag", wb.FieldType.UINT8)],
))
