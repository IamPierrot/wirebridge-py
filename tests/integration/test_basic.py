import json

from .host import Host


COLUMNS = ('frame.number', 'frame.protocols', '_ws.col.protocol', '_ws.col.info')
PROBE = 'tests/integration/basic/probe.py'


class BasicTests(Host):
    def test_accepted_without_fields(self):
        self.install('examples/minimal.py')
        self.assertEqual(self.fields('wbmini', 'frame.number'), '1')

    def test_mmt(self):
        rejected = 'frame.number >= 2 && frame.number <= 5'
        baseline = self.fields(rejected, *COLUMNS)
        self.install('examples/mmt.py')
        self.assertIn(self.plugin.name, self.run_tshark('-G', 'plugins'))
        self.assertIn('MMT Protocol\tMMT\tmmt\t', self.run_tshark('-G', 'protocols'))
        registry = self.run_tshark('-G', 'fields,mmt')
        for field in ('mmt.type\tType', 'mmt.conn_id\tConnection ID', 'mmt.pkt_num\tPacket Number'):
            self.assertIn(field, registry)
        # Wrong port, short payload, truncated capture and empty datagram.
        self.assertEqual(self.fields(rejected, *COLUMNS), baseline)
        self.assertEqual(self.fields('mmt', 'frame.number', 'mmt.type', 'mmt.conn_id', 'mmt.pkt_num',
                                     '_ws.col.protocol', '_ws.col.info'),
                         '1\t0x2a\t0x01020304\t72623859790382856\tMMT\tType: 42')
        self.assertEqual(self.fields(
            'mmt.type == 42 && mmt.conn_id == 0x01020304 && mmt.pkt_num == 72623859790382856',
            'frame.number'), '1')
        # No filter or field extraction: dissection must also work without a tree.
        self.assertIn('Type: 42', self.read('-c', '1'))
        summary, = self.read('-2', '-Y', 'mmt').splitlines()
        self.assertIn('Type: 42', summary)
        packet, = json.loads(self.read('-Y', 'mmt', '-T', 'json', '-e', 'mmt.type',
                                       '-e', 'mmt.conn_id', '-e', 'mmt.pkt_num'))
        self.assertEqual(packet['_source']['layers'], {
            'mmt.type': ['0x2a'], 'mmt.conn_id': ['0x01020304'], 'mmt.pkt_num': ['72623859790382856'],
        })

    def test_mixed_detection(self):
        miss = self.fields('frame.number == 9', *COLUMNS)
        self.install('examples/heuristic.py')
        self.assertEqual(self.fields('frame.number == 9', *COLUMNS), miss)
        args = ('-Y', 'wbguess', '-T', 'fields', '-e', 'frame.number')
        for options in ((), ('-2',), ('-o', 'udp.try_heuristic_first:TRUE')):
            with self.subTest(options=options):
                self.assertEqual(self.read(*options, *args, '-e', 'wbguess.code').splitlines(),
                                 ['7\td', '8\th', '10\ta,b'])
        self.assertEqual(self.read('--disable-heuristic', 'wbguess_udp', *args).splitlines(), ['7', '10'])
        self.assertEqual(self.fields('http.content_type == "application/x-wirebridge" && wbguess',
                                     'wbguess.code'), 'a,b')

    def test_multi_protocol(self):
        self.install('examples/mmt.py', 'examples/multi.py')
        self.assertEqual(self.fields('wba || wbb', 'frame.number', '_ws.col.protocol',
                                     'wba.value', 'wbb.value'),
                         '11\tWBA\t1\t\n12\tWBB\t\t2\n13\tWBA\t3\t\n14\tWBB\t\t4')
        self.assertEqual(self.read('--disable-heuristic', 'wba_udp', '-Y', 'wba || wbb',
                                   '-T', 'fields', '-e', 'frame.number').splitlines(), ['11', '12', '14'])
        self.assertEqual(self.read('-2', '-Y', 'mmt || wba || wbb', '-T', 'fields',
                                   '-e', 'frame.number', '-e', '_ws.col.protocol').splitlines(),
                         ['1\tMMT', '11\tWBA', '12\tWBB', '13\tWBA', '14\tWBB'])

    def test_packet_metadata(self):
        self.install(PROBE)
        prefixes = [
            '15 192.0.2.1 192.0.2.2 True 51014 49005 4/4 ',
            '16 192.0.2.1 192.0.2.2 True 51015 49005 1/4 ',
            '17 02:00:00:00:00:01 02:00:00:00:00:02 False 0 0 4/4 ',
            '18 192.0.2.1 192.0.2.2 True 51017 49005 60004/60004 ',
        ]
        for options in ((), ('-2',)):
            rows = self.read(*options, '-c', '18', '-Y', 'wbprobe', '-T', 'fields',
                             '-e', '_ws.col.info').splitlines()
            for index, (row, prefix) in enumerate(zip(rows, prefixes, strict=True)):
                prefix += f'{bool(options)} '
                self.assertTrue(row.startswith(prefix), row)
                layers = row[len(prefix):]
                self.assertIn('eth', layers)
                self.assertEqual('ip:udp' in layers, index != 2)

    def check_rejected(self, script, selection, count):
        args = ('-n', '-r', str(self.capture), '-c', str(count), '-Y', selection, '-T', 'fields',
                '-e', 'frame.number', '-e', 'frame.protocols', '-e', '_ws.col.protocol', '-e', '_ws.col.info')
        baseline = self.run_tshark(*args)
        self.install(script)
        output, diagnostics = self.tshark(*args)
        self.assertEqual(output, baseline)
        self.assertIn('wirebridge:', diagnostics)
        self.assertNotIn('private-exception-detail', diagnostics)

    def test_invalid_results(self):
        self.check_rejected(PROBE, 'frame.number >= 19 && frame.number <= 34', 35)
        # No partial field even after a valid prefix. Frame 35 still works after all errors.
        self.assertEqual(self.fields('wbprobe || wbprobe.op', 'frame.number', 'wbprobe.op'),
                         '15\t77\n16\t\n17\t77\n18\t77\n35\t77')

    def test_heuristic_failures(self):
        self.check_rejected('tests/integration/basic/bad_match.py', 'frame.number >= 8', 9)

    def test_invalid_registration_is_atomic(self):
        # The valid port must not survive failure of a later descriptor or setup.
        script = self.home / 'registration.py'
        args = ('-n', '-r', str(self.capture), '-c', '18', '-T', 'fields',
                '-e', 'frame.number', '-e', 'frame.protocols', '-e', '_ws.col.protocol', '-e', '_ws.col.info')
        baseline = self.run_tshark(*args)
        cases = {
            'field': 'fields.append(fields[0])',
            'duplicate': 'bindings.append(bindings[0])',
            'table': "bindings.append(wb.Binding('wbprobe.missing', uint=1))",
            'kind': "bindings.append(wb.Binding('media_type', uint=1))",
            'range': "bindings.append(wb.Binding('ethertype', uint=65536))",
            'parent': "heuristics.append(wb.HeuristicBinding('wbprobe_missing', 'wbprobe_bad', bool))",
            'setup': 'setup = lambda: 1 / 0',
        }
        script.touch()
        self.install(script)
        for case, change in cases.items():
            with self.subTest(case=case):
                script.write_text(f"""import wirebridge as wb
fields = [wb.FieldSpec(1, 'Operation', 'wbprobe.op', wb.FieldType.UINT8)]
bindings = [wb.Binding('udp.port', uint=49005)]
heuristics = []
setup = None
{change}
def dissect(packet):
    return wb.Result(accepted=True, consumed=len(packet.data), protocol='BROKEN')
wb.register(wb.ProtocolSpec('WireBridge Probe', 'WBPROBE', 'wbprobe', dissect,
    fields=fields, bindings=bindings, heuristics=heuristics, setup=setup))
""")
                output, diagnostics = self.tshark(*args)
                self.assertIn('wirebridge:', diagnostics)
                self.assertEqual(output, baseline)
