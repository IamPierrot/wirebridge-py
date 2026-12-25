from struct import pack

from .host import Host


class State(Host):
    def test_interleaved_flows(self):
        self.install("examples/state.py")
        # Raw IPv4/UDP. The third marker declines; the fourth reverses flow one.
        with self.capture.open("wb") as capture:
            capture.write(pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
            for src, dst, sport, dport, marker in (
                (1, 2, 51000, 49064, 1),
                (1, 2, 51001, 49064, 1),
                (1, 2, 51000, 49064, 0),
                (2, 1, 49064, 51000, 1),
                (1, 2, 51001, 49064, 1),
            ):
                capture.write(pack("<IIII", 1, 0, 29, 29))
                capture.write(bytes.fromhex("4500001d 00000000 4011f6cc"))
                capture.write(bytes((192, 0, 2, src, 192, 0, 2, dst)))
                capture.write(pack("!HHHHB", sport, dport, 9, 0, marker))

        for flags, value in (((), "false"), (("-2",), "true")):
            with self.subTest(flags=flags):
                suffix = f" visited={value} replay={value} saved={value}"
                rows = ("1\t1/1/1", "2\t2/1/1", "4\t3/2/1", "5\t4/2/1")
                output = self.read(*flags, "-Y", "wbstate", "-T", "fields",
                                   "-e", "frame.number", "-e", "_ws.col.info")
                self.assertEqual(output.splitlines(), [row + suffix for row in rows])
