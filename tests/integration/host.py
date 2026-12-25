"""TShark subprocesses are test drivers only; the adapter runs in-process."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from .fixtures import write_capture

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(os.getenv('WB_TEST_PLUGIN'), 'run sh tests/dissect.sh <adapter.so>')
class Host(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.capture = self.home / 'test.pcapng'
        self.plugin = Path(os.environ['WB_TEST_PLUGIN']).resolve(strict=True)
        self.scripts = ''
        self.extra_env = {}
        folders = self.run_tshark('-G', 'folders')
        personal, = (line.split(':', 1)[1].strip() for line in folders.splitlines()
                     if line.startswith('Personal Plugins:'))
        self.epan = (Path(personal) / 'epan').resolve()
        self.assertTrue(self.epan.is_relative_to(self.home), self.epan)
        self.epan.mkdir(parents=True, exist_ok=True)
        write_capture(self.capture)

    def install(self, *scripts):
        self.scripts = os.pathsep.join(str((ROOT / p).resolve(strict=True)) for p in scripts)
        shutil.copyfile(self.plugin, self.epan / self.plugin.name)

    def tshark(self, *args):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(('WIRESHARK_', 'WIREBRIDGE_', 'XDG_'))}
        env.update(HOME=str(self.home), XDG_DATA_HOME=str(self.home), XDG_CACHE_HOME=str(self.home),
                   XDG_CONFIG_HOME=str(self.home), WIREBRIDGE_SCRIPTS=self.scripts, LC_ALL='C.UTF-8')
        env.update(self.extra_env)
        proc = subprocess.run(['tshark', *args], cwd=self.home, env=env, capture_output=True,
                              text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, f'{args}: {proc.stderr}')
        self.assertNotRegex(proc.stderr.lower(), 'missing decoder|dissector bug|dissector error|traceback')
        return proc.stdout.rstrip('\n'), proc.stderr

    def run_tshark(self, *args):
        return self.tshark(*args)[0]

    def read(self, *args):
        return self.run_tshark('-r', self.capture, *args)

    def fields(self, selection, *names):
        return self.read('-Y', selection, '-T', 'fields', *(arg for n in names for arg in ('-e', n)))
