import os
import shutil

from .host import Host


class Loading(Host):
    def test_no_implicit_imports(self):
        marker = self.home / 'executed'
        for name in ('sitecustomize.py', 'wirebridge.py', 'probe.py'):
            (self.home / name).write_text(f'open({str(marker)!r}, "w").close()\n')
        self.install('examples/minimal.py')
        self.extra_env.update(PYTHONPATH=str(self.home), PYTHONHOME=str(self.home))
        self.assertEqual(self.fields('wbmini', 'frame.number'), '1')
        for bad in ('', 'probe.py', './probe.py', str(self.home), str(self.capture),
                    str(self.home / 'missing.py'), self.scripts + os.pathsep + 'probe.py'):
            with self.subTest(path=bad):
                self.scripts = bad
                protocols, diagnostic = self.tshark('-G', 'protocols')
                self.assertNotIn('\twbmini\t', protocols)
                self.assertIn('wirebridge:', diagnostic)
        self.assertFalse(marker.exists())

    def test_import_failure_disables_entire_bundle(self):
        script = self.home / 'error.py'
        script.write_text('raise KeyboardInterrupt("private-exception-detail")\n')
        self.install('examples/mmt.py', script)
        protocols, diagnostic = self.tshark('-G', 'protocols')
        self.assertNotIn('\tmmt\t', protocols)
        self.assertIn('wirebridge:', diagnostic)
        self.assertNotIn('private-exception-detail', diagnostic)

    def test_second_adapter_does_not_initialize_another_interpreter(self):
        self.install('examples/minimal.py')
        shutil.copyfile(self.plugin, self.epan / 'wb_second.so')
        result, diagnostic = self.tshark('-r', self.capture, '-Y', 'wbmini', '-T', 'fields',
                                         '-e', 'frame.number')
        self.assertEqual(result, '1')
        self.assertIn('interpreter already active', diagnostic)

    def test_diagnostics_are_bounded(self):
        script = self.home / 'fail.py'
        script.write_text('''import wirebridge as wb
def fail(p):
    raise RuntimeError("private-exception-detail")
wb.register(wb.ProtocolSpec("Failure probe", "WBFAIL", "wbfail", fail,
    bindings=[wb.Binding("udp.port", uint=49005)]))
''')
        self.install(script)
        out, diagnostic = self.tshark('-r', self.capture, '-Y', 'wbfail', '-T', 'fields', '-e', 'frame.number')
        self.assertEqual(out, '')
        self.assertEqual(diagnostic.count('wirebridge: wbfail:'), 8)
        self.assertNotIn('private-exception-detail', diagnostic)
