# Porting an existing dissector

Behavior reference: [WireBridge Go v1.0.1](https://github.com/IamPierrot/wirebridge-go/tree/v1.0.1), commit `51e9b2931e3b1dcc2dca9204ef764197fdc317570a8f9ce7232bfa8cb29bcfd5`. Compare its `docs/` and `tests/integration/` with the Python API and fixtures. The two SDKs share the C ABI, not a build or runtime dependency.

| Go reference | Python contract and checks |
| --- | --- |
| `docs/api.md`, `mmt_test.go`, `nested_test.go` | Replace `init` and `Register` with module-level `register`. Use typed specs, local field IDs and `snake_case`. `setup()` raises instead of returning a Go error. Decline with `Result()`. Frame 1 of MMT gives `0x2a`, `0x01020304`, `72623859790382856`; frames 2–5 must keep their original columns. |
| `docs/fields.md`, `fields_test.go` | Use Python bool, int, str, bytes, float or `Timestamp` instead of Go value constructors. Masks, value labels, expert fields, generated items, repeated fields, depth and captured-buffer ranges follow the same native rules. |
| `detection_test.go`, `multi_test.go`, `probe_test.go` | Numeric and string selectors are typed keys. Heuristics return bool; cache only deterministic ordinary dissections. Multiple protocols share one plugin. A second independent Python adapter is not a second interpreter. |
| `docs/state.md`, `state_test.go` | Use byte values with scoped state, replay and saved frame annotations. Repeat and two-pass calls must not duplicate writes. |
| `docs/prefs.md`, `prefs_test.go` | Read a mapping of names to immutable typed values, not typed Go getters. A missing key follows Python mapping semantics. EPAN owns port rebinding. |
| `docs/tcp.md`, `tcp_test.go` | Decode As and TCP requests use host reassembly, including partial prefixes, gaps and retransmissions. Do not buffer transport segments in Python. |
| `docs/child.md`, `child_test.go` | One named or typed target per call; offsets are absolute within the supplied buffer. Native code owns synchronous dispatch and recursion limits. |

## Wirego v2.1.0

The [Go migration audit](https://github.com/IamPierrot/wirebridge-go/blob/v1.0.1/docs/wirego-migration.md) identifies Quarkslab [Wirego v2.1.0](https://github.com/quarkslab/wirego/tree/f97d05552e7e864a3fec9057a18b6c67cf03765c), commit `f97d05552e7e864a3fec9057a18b6c67cf03765c`. Replace endpoint configuration, the listener and ZMQ command loop with explicit trusted imports. Move name, filter, fields and detection callbacks into `ProtocolSpec`; port parsing into `dissect(packet)`. Cache and setup are per-spec policies. There is no upstream wire protocol compatibility or process isolation.

Wirego's root license is GPL v2. Its bridge credits Benoit Girard and Gerald Combs and its Python SDK credits Benoit Girard, with GPL-2.0-or-later notices. This implementation uses the behavior as reference without copying GPL sources. The MIT license here does not supersede Wireshark's or any linked library's licensing obligations.
