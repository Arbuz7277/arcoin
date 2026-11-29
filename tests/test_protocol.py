import random
import unittest

import params
import protocol as pr
from block import BlockHeader


def header(n=0):
    return BlockHeader(bytes([n]) * 32, bytes([n + 1]) * 32, 1_700_000_000 + n, 0x1F080000, n)


class ProtocolTest(unittest.TestCase):
    def test_encode_decode(self):
        msg = pr.encode(pr.PING, pr.encode_nonce(7))
        self.assertEqual(pr.decode(msg), (pr.PING, pr.encode_nonce(7)))

    def test_unknown_and_malformed_commands(self):
        for bad in (b"", b"short", b"nonsense".ljust(12, b"\0"), b"pi\0ng".ljust(12, b"\0"),
                    "пинг".encode().ljust(12, b"\0"), b"\xff" * 12):
            with self.assertRaises(pr.ProtocolError):
                pr.decode(bad)

    def test_payload_limits_checked_before_parsing(self):
        with self.assertRaises(pr.ProtocolError):
            pr.decode(b"verack".ljust(12, b"\0") + b"x")
        with self.assertRaises(pr.ProtocolError):
            pr.decode(b"ping".ljust(12, b"\0") + bytes(9))
        with self.assertRaises(pr.ProtocolError):
            pr.decode(b"tx".ljust(12, b"\0") + bytes(200_001))

    def test_version_roundtrip(self):
        v = pr.Version(1, 1, 1700000000, 99, 123, 28333, bytes(32), "/test/")
        self.assertEqual(pr.parse_version(v.encode()), v)

    def test_version_trailing_and_truncated(self):
        raw = pr.Version(1, 1, 1, 1, 1, 1, bytes(32), "a").encode()
        for bad in (raw + b"x", raw[:-1], raw[:10], b""):
            with self.assertRaises(pr.ProtocolError):
                pr.parse_version(bad)

    def test_addr_roundtrip_v4_v6(self):
        addrs = [pr.NetAddr(1_700_000_000, "8.8.8.8", 28333), pr.NetAddr(1_700_000_001, "2001:db8::1", 1234)]
        self.assertEqual(pr.parse_addr(pr.encode_addr(addrs)), addrs)

    def test_addr_count_lies(self):
        with self.assertRaises(pr.ProtocolError):
            pr.parse_addr(b"\xff\xff")
        with self.assertRaises(pr.ProtocolError):
            pr.parse_addr(b"\x00\x02" + bytes(28))   # заявлено 2, данных на 1

    def test_inv_roundtrip_and_limits(self):
        items = [(pr.INV_TX, b"a" * 32), (pr.INV_BLOCK, b"b" * 32)]
        self.assertEqual(pr.parse_inv(pr.encode_inv(items)), items)
        with self.assertRaises(pr.ProtocolError):
            pr.parse_inv(b"\x00\x00\x13\x89" + b"")            # 5001 > MAX_INV
        with self.assertRaises(pr.ProtocolError):
            pr.parse_inv(b"\x00\x00\x00\x01\x09" + bytes(32))  # неизвестный тип
        with self.assertRaises(ValueError):
            pr.encode_inv([(pr.INV_TX, bytes(32))] * (pr.MAX_INV + 1))

    def test_headers_roundtrip_and_limits(self):
        hs = [header(i) for i in range(3)]
        self.assertEqual([h.to_bytes() for h in pr.parse_headers(pr.encode_headers(hs))], [h.to_bytes() for h in hs])
        with self.assertRaises(pr.ProtocolError):
            pr.parse_headers(b"\xff\xff")
        with self.assertRaises(pr.ProtocolError):
            pr.parse_headers(b"\x00\x01" + bytes(10))

    def test_getheaders(self):
        loc = [bytes([i]) * 32 for i in range(5)]
        self.assertEqual(pr.parse_getheaders(pr.encode_getheaders(loc, b"s" * 32)), (loc, b"s" * 32))
        with self.assertRaises(pr.ProtocolError):
            pr.parse_getheaders(bytes([pr.MAX_LOCATOR + 1]) + bytes(32 * 70))

    def test_every_parser_survives_random_garbage(self):
        """Фаззинг: на любом мусоре парсеры бросают только ProtocolError."""
        rng = random.Random(1234)
        parsers = [pr.parse_version, pr.parse_nonce, pr.parse_addr, pr.parse_inv, pr.parse_headers, pr.parse_getheaders]
        for _ in range(3000):
            data = rng.randbytes(rng.randint(0, 200))
            for parse in parsers:
                try:
                    parse(data)
                except pr.ProtocolError:
                    pass

    def test_decode_survives_random_garbage(self):
        rng = random.Random(99)
        for _ in range(2000):
            try:
                pr.decode(rng.randbytes(rng.randint(0, 80)))
            except pr.ProtocolError:
                pass

    def test_block_limit_follows_params(self):
        self.assertGreater(pr.MAX_PAYLOAD[pr.BLOCK], params.MAX_BLOCK_SIZE)
