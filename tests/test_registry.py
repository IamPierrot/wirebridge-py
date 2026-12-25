import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import wirebridge as wb
from wirebridge.registry import Registry


class Registration(unittest.TestCase):
    def setUp(self):
        self.registry = Registry()
        self.spec = wb.ProtocolSpec('Example', 'EXAMPLE', 'ex', lambda _: wb.Result(),
                                    bindings=[wb.Binding('udp.port', uint=9000)])

    def test_metadata_snapshot_and_setup_order(self):
        setup = []
        labels = {1: 'one'}
        fields = [wb.FieldSpec(1, 'Test', 'ex.test', wb.FieldType.UINT8, values=labels)]
        self.registry.register(replace(self.spec, fields=fields, setup=lambda: setup.append('ex')))
        fields.clear()
        labels[1] = 'changed'
        self.spec.bindings.clear()
        self.registry.register(wb.ProtocolSpec('Second', 'SECOND', 'second', self.spec.dissect,
                                               setup=lambda: setup.append('second')))
        self.assertEqual(setup, [])
        first, second = self.registry.freeze()
        self.assertEqual(setup, ['ex', 'second'])
        self.assertEqual(first.bindings[0].uint, 9000)
        self.assertEqual(first.fields[0].values[1], 'one')
        self.assertEqual(second.filter, 'second')
        with self.assertRaises(RuntimeError):
            self.registry.register(self.spec)
        with self.assertRaises(RuntimeError):
            self.registry.freeze()

    def test_freeze_precedes_setup_even_on_failure(self):
        self.registry.register(replace(self.spec, setup=lambda: self.registry.register(self.spec)))
        with self.assertRaises(RuntimeError):
            self.registry.freeze()
        with self.assertRaises(RuntimeError):
            self.registry.register(self.spec)

    def test_registration_is_host_thread_only(self):
        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.assertRaises(RuntimeError):
                pool.submit(self.registry.register, self.spec).result()
        with self.assertRaises(ValueError):
            self.registry.freeze()
