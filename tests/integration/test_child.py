import os
from unittest.mock import patch

from .host import Host


class Child(Host):
    def test_dispatch(self):
        self.install("examples/child.py")
        fields = "\t77\t4554\tET\t84,77,65\tWBLEAF\tapplication/x-wb-child"
        for passes in ((), ("-2",)):
            with self.subTest(passes=passes):
                out = self.read(*passes, "-Y", "wbparent", "-T", "fields", "-e", "frame.number",
                                "-e", "wbparent.tag", "-e", "data.data", "-e", "wbnum.body",
                                "-e", "wbleaf.byte", "-e", "_ws.col.protocol", "-e", "_ws.col.info")
                self.assertEqual(out.splitlines(), ["15" + fields, "35" + fields])

    def test_invalid_batches(self):
        args = ("-n", "-r", self.capture, "-Y", "frame.number == 16 || frame.number in {19..22}",
                "-T", "fields", "-e", "frame.number", "-e", "frame.protocols",
                "-e", "_ws.col.protocol", "-e", "_ws.col.info", "-e", "data.data")
        baseline = self.run_tshark(*args)
        self.install("tests/integration/extended/child_failures.py")
        with patch.dict(os.environ, WB_TEST_CHILD="invalid"):
            out, err = self.tshark(*args)
        self.assertEqual(out, baseline)
        self.assertEqual(err.count("wirebridge: wbparent: invalid packet or result"), 5, err)

    def test_duplicate_table(self):
        self.install("tests/integration/extended/child_failures.py")
        with patch.dict(os.environ, WB_TEST_CHILD="collision"):
            out, err = self.tshark("-n", "-r", self.capture, "-Y", "frame.number == 15",
                                   "-T", "fields", "-e", "frame.protocols")
        self.assertNotIn("wbparent", out)
        self.assertIn("duplicate dissector table", err)

    def test_limits_and_recovery(self):
        self.install("tests/integration/extended/child_failures.py")
        for mode, count, diagnostic in (
            ("cycle", 9, "nesting limit"),
            ("fanout", 65, "nesting limit"),
            ("exception", 1, "EPAN exception"),
        ):
            with self.subTest(mode=mode), patch.dict(os.environ, WB_TEST_CHILD=mode):
                out, err = self.tshark("-n", "-r", self.capture, "-Y", "wbparent", "-T", "fields",
                                       "-e", "frame.number", "-e", "wbparent.tag",
                                       "-e", "data.data", "-e", "wbnum.body")
                tags = ",".join(["77"] * count)
                self.assertEqual(out.splitlines(), [f"15\t{tags}\t\t", "35\t77\t4554\tET"])
                self.assertIn("wirebridge: child: " + diagnostic, err)
