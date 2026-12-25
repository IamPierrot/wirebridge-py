from .host import Host


class Preferences(Host):
    def test_preferences(self):
        self.install("examples/preferences.py")
        decodes = self.run_tshark("-G", "decodes")
        self.assertIn("tcp.port\t49021\twbprefs", decodes)
        self.assertIn("sctp.port\t49022\twbprefs", decodes)

        fields = ("-n", "-r", self.capture, "-Y", "wbprefs", "-T", "fields",
                  "-e", "frame.number", "-e", "_ws.col.info")
        defaults = "7\tdefault 7 false 49003\n11\tdefault 7 false 49003"
        for flags, expected in (
            ((), defaults),
            (("-o", "wbprefs.port:49003", "-o", "wbprefs.port:49003"), defaults),
            (("-2", "-o", "wbprefs.port:49004", "-o", "wbprefs.detect:TRUE",
              "-o", "wbprefs.limit:42", "-o", "wbprefs.label:custom"),
             "7\tcustom 42 true 49004\n8\tcustom 42 true 49004\n12\tcustom 42 true 49004"),
            (("-o", "wbprefs.limit:0", "-o", "wbprefs.label:changed"),
             "7\tchanged 0 false 49003\n11\tchanged 0 false 49003"),
            (("-o", "wbprefs.port:0"), "7\tdefault 7 false 0"),
        ):
            with self.subTest(flags=flags):
                self.assertEqual(self.run_tshark(*flags, *fields).rstrip("\n"), expected)

        for option in ("port:65536", "port:49002", "label:" + "x" * 4097):
            with self.subTest(option=option[:20]):
                out, err = self.tshark("-o", "wbprefs." + option, "-o", "wbprefs.limit:42", *fields)
                self.assertEqual(out.rstrip("\n"), defaults)
                self.assertIn("invalid preferences or port already in use", err)
