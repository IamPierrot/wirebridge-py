"""Synthetic Ethernet pcapng shared with wirebridge-go/tests/gen."""

from pathlib import Path
from struct import iter_unpack, pack


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\0'
    total = sum(word for word, in iter_unpack('!H', data))
    while total > 0xffff:
        total = (total >> 16) + (total & 0xffff)
    return total ^ 0xffff


def _ethernet(kind: int, payload: bytes) -> bytes:
    return bytes.fromhex('020000000002 020000000001') + pack('!H', kind) + payload


def _ipv4(protocol: int, segment: bytes) -> bytes:
    addresses = bytes.fromhex('c0000201 c0000202')
    header = pack('!BBHHHBBH', 0x45, 0, 20 + len(segment), 0, 0x4000, 64, protocol, 0) + addresses
    if protocol == 6:
        pseudo = addresses + pack('!HH', protocol, len(segment))
        segment = segment[:16] + pack('!H', _checksum(pseudo + segment)) + segment[18:]
    return _ethernet(0x0800, header[:10] + pack('!H', _checksum(header)) + addresses + segment)


def _block(kind: int, words: tuple[int, ...], data: bytes = b'') -> bytes:
    padding = -len(data) & 3
    size = 12 + 4 * len(words) + len(data) + padding
    return pack(f'<{2 + len(words)}I', kind, size, *words) + data + pack(f'<{padding}xI', size)


def write_capture(path: Path) -> None:
    capture = bytearray(_block(0x0a0d0d0a, (0x1a2b3c4d, 1, 0xffffffff, 0xffffffff)))
    capture.extend(_block(1, (1, 65535)))
    frame = 0

    def packet(data: bytes, cut: int = 0) -> None:
        nonlocal frame
        frame += 1
        length = len(data) - cut
        capture.extend(_block(6, (0, 0, frame * 1000, length, len(data)), data[:length]))

    def udp(port: int, payload: bytes, cut: int = 0) -> None:
        segment = pack('!4H', 51000 + frame, port, len(payload) + 8, 0) + payload
        packet(_ipv4(17, segment), cut)

    mmt = bytes.fromhex('2a 01020304 0102030405060708')
    udp(9000, mmt)
    udp(49000, mmt)
    udp(9000, mmt[:4])
    udp(9000, mmt, cut=8)
    udp(9000, b'')
    nested = bytes.fromhex('0709 3412 78563412 1032547698badcfe fe d4fe c01dfeff fffffffeffffffff 0100')
    udp(49001, nested + 'OKπ!go!'.encode() + bytes.fromhex('00 deadbeef'))
    udp(49002, b'WBd')
    udp(49000, b'WBh')
    udp(49000, b'NO!')

    # Two media_type sub-buffers in one TCP segment.
    post = (b'POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-wirebridge\r\n'
            b'Content-Length: 3\r\n\r\n')
    tcp = pack('!HHIIHHHH', 50000, 80, 1, 1, 0x5018, 65535, 0, 0)
    packet(_ipv4(6, tcp + post + b'WBa' + post + b'WBb'))
    udp(49003, b'A1')
    udp(49004, b'B2')
    udp(49000, b'A3')
    udp(49000, b'B4')
    udp(49005, b'META')
    udp(49005, b'META', cut=3)
    packet(_ethernet(0x88b5, b'META'))
    udp(49005, b'META' + bytes(60000))
    for op in range(16):
        udp(49005, bytes([op]) + b'x')
    udp(49005, b'META')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(capture)
