import xml.etree.ElementTree as ET

from .host import Host


class FieldTests(Host):
    def test_nested(self):
        self.install('examples/nested.py')
        self.assertEqual(self.fields(
            'wbnest', 'frame.number', '_ws.col.protocol', '_ws.col.info', 'wbnest.tag',
            'wbnest.u16', 'wbnest.u32', 'wbnest.u64', 'wbnest.i8', 'wbnest.i16', 'wbnest.i32',
            'wbnest.i64', 'wbnest.flag', 'wbnest.status', 'wbnest.label', 'wbnest.name', 'wbnest.blob',
        ), '6\tRECORD\tNested record\t7,9\t4660\t305419896\t18364758544493064720\t-2\t-300'
           '\t-123456\t-4294967297\tTrue,False\tOK\tπ!\tgo!\tdeadbeef')
        self.assertEqual(self.fields(
            'wbnest.record && wbnest.numbers && wbnest.name == "go!" && wbnest.blob == de:ad:be:ef',
            'frame.number'), '6')

        tree = ET.fromstring(self.read('-Y', 'wbnest', '-T', 'pdml'))
        proto, = tree.findall("packet/proto[@name='wbnest']")
        for parent, names in [(proto, 'record'), (proto[0], 'tag tag numbers status label name blob'),
                              (proto[0][2], 'u16 u32 u64 i8 i16 i32 i64 flag flag')]:
            self.assertEqual([field.get('name') for field in parent.findall('field')],
                             ['wbnest.' + name for name in names.split()])
        self.assertEqual(proto[0][2][0].get('value'), '3412')

    def test_extended_fields(self):
        self.install('examples/fields.py')
        self.assertEqual(self.fields('wbf', 'wbf.ipv4', 'wbf.ipv6', 'wbf.mac'),
                         '7.9.52.18,192.0.2.1\t709:3412:7856:3412:1032:5476:98ba:dcfe,2001:db8::1'
                         '\t07:09:34:12:78:56,02:01:02:03:04:05')
        self.assertEqual(self.fields('wbf', 'wbf.single', 'wbf.double', 'wbf.time'),
                         '1.99739844e-07,1.25\t1.1201781361794272e-221,-2.5'
                         '\t1973-09-28T05:54:26.000000000Z,2000-01-01T00:00:00.123456789Z')
        self.assertEqual(self.fields(
            'wbf.bits == 225 && wbf.mode == 9 && wbf.wide == 1125899906842624',
            'wbf.mode', 'wbf.flag', 'wbf.count', 'wbf.delta', 'wbf.label', 'wbf.cstring', 'wbf.bytes',
        ), '9,0,7\tTrue,False,True\t-42\t-281474976710656\tderived π\twithout NUL\t0001ff')
        self.assertEqual(self.fields('wbf', 'wbf.u8', 'wbf.u32', 'wbf.i8', 'wbf.i16'),
                         '255\t4294967295\t-128\t-32768')
        self.assertEqual(self.fields('wbf.warning && wbf.gap', '_ws.expert.message',
                                     '_ws.expert.group', '_ws.expert.severity'),
                         'Bad mode: 100% %s,Sequence gap\t150994944,33554432\t6291456,4194304')
        tree = self.read('-2', '-Y', 'wbf', '-V')
        for label in ('Mode: Busy (9)', 'Mode: Idle (0)', 'Crossing: Handoff (225)',
                      'Wide: Large (1125899906842624)', '[Count: -42]', '[Generated]',
                      'Expert Info (Warning/Protocol)'):
            self.assertIn(label, tree)
