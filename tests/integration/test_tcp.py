from struct import iter_unpack, pack, pack_into

from .host import Host


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for word, in iter_unpack("!H", data))
    while total > 0xFFFF:
        total = (total >> 16) + (total & 0xFFFF)
    return total ^ 0xFFFF


def write_stream(path, segments, port=49010):
    # Raw IPv4 with a SYN. Sequence numbers deliberately need not follow file order.
    addresses = bytes((192, 0, 2, 1, 192, 0, 2, 2))
    with path.open("wb") as capture:
        capture.write(pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for i, (seq, data) in enumerate(((0, b""), *segments)):
            length = 40 + len(data)
            ip = pack("!BBHHHBBH", 0x45, 0, length, 0, 0x4000, 64, 6, 0) + addresses
            tcp = pack("!HHIIBBHHH", 50000, port, seq, int(i != 0), 0x50,
                       0x10 if i else 0x02, 65535, 0, 0) + data
            packet = bytearray(ip + tcp)
            pack_into("!H", packet, 10, checksum(ip))
            pack_into("!H", packet, 36, checksum(addresses + pack("!HH", 6, len(tcp)) + tcp))
            capture.write(pack("<IIII", 1, i * 100, length, length))
            capture.write(packet)


class TCP(Host):
    def test_decode_as(self):
        self.install("examples/tcp.py")
        segments = [(1, b"\x00\x02ok")]
        write_stream(self.capture, segments)
        self.assertEqual(self.fields("wbtcp || wbalternate", "frame.number"), "")
        for name in ("wbtcp", "wbalternate"):
            output = self.read("-d", "tcp.port==49010," + name, "-Y", name,
                               "-T", "fields", "-e", "frame.number", "-e", name + ".message")
            self.assertEqual(output.rstrip("\n"), "2\tok")
        write_stream(self.capture, segments, port=49011)
        self.assertEqual(self.fields("wbtcp", "frame.number", "wbtcp.message"), "2\tok")
        override = self.read("-d", "tcp.port==49011,wbalternate", "-Y", "wbalternate",
                             "-T", "fields", "-e", "frame.number", "-e", "wbalternate.message")
        self.assertEqual(override.rstrip("\n"), "2\tok")

    def test_reassembly(self):
        self.install("examples/tcp.py")
        flags = ("-d", "tcp.port==49010,wbtcp", "-o", "tcp.desegment_tcp_streams:TRUE",
                 "-o", "tcp.reassemble_out_of_order:TRUE")
        for case, segments, expected, wire in (
            ("segmented", [(1, b"\x00\x05he"), (5, b"ll"), (7, b"o")], "4\thello", None),
            ("split header", [(1, b"\x00"), (2, b"\x05he"), (5, b"llo")], "4\thello", None),
            ("multiple", [(1, b"\x00\x03one\x00\x03two")], "2\tone,two", None),
            ("prefix", [(1, b"\x00\x03one\x00\x03t"), (9, b"wo")], "2\tone\n3\ttwo", None),
            ("duplicate", [(1, b"\x00\x05he"), (1, b"\x00\x05he"), (5, b"llo")],
             "4\thello", "1\t4\n1\t4\n5\t3"),
            ("gap", [(1, b"\x00\x05h"), (6, b"lo"), (4, b"el")],
             "4\thello", "1\t3\n6\t2\n4\t2"),
        ):
            with self.subTest(case=case):
                write_stream(self.capture, segments)
                if wire:
                    ranges = self.read(*flags, "-Y", "tcp.len > 0", "-T", "fields",
                                       "-e", "tcp.seq_raw", "-e", "tcp.len")
                    self.assertEqual(ranges.rstrip("\n"), wire)
                for passes in ((), ("-2",)):
                    out = self.read(*passes, *flags, "-Y", "wbtcp", "-T", "fields",
                                    "-e", "frame.number", "-e", "wbtcp.message")
                    self.assertEqual(out.rstrip("\n"), expected)

    def test_desegmentation_disabled(self):
        self.install("examples/tcp.py")
        for segments, expected in (
            ([(1, b"\x00\x05he"), (5, b"llo")], ""),
            ([(1, b"\x00\x03one\x00\x03t")], "2\tone"),
        ):
            write_stream(self.capture, segments)
            out = self.read("-d", "tcp.port==49010,wbtcp", "-o", "tcp.desegment_tcp_streams:FALSE",
                            "-Y", "wbtcp", "-T", "fields", "-e", "frame.number", "-e", "wbtcp.message")
            self.assertEqual(out.rstrip("\n"), expected)

    def test_unsupported_decode_as(self):
        tables = self.run_tshark("-G", "dissector-tables").splitlines()
        table = next(line.split("\t", 1)[0] for line in tables
                     if line.startswith("tcp.") and line.endswith("Decode As not supported"))
        script = self.home / "unsupported.py"
        script.write_text(
            "import wirebridge as wb\n"
            "wb.register(wb.ProtocolSpec('Unsupported TCP', 'WBBADTCP', 'wbbadtcp', "
            "lambda packet: wb.Result(), "
            f"bindings=[wb.Binding({table!r}, wb.BindingKind.DECODE_AS)]))\n"
        )
        self.install(script)
        _, err = self.tshark("-G", "protocols")
        self.assertIn(f"wirebridge: {table}:", err)
