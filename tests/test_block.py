import unittest
from unittest import mock

import params
from block import Block, BlockHeader, InvalidBlock
from tests.helpers import ADDR, TS, coinbase, make_block, spend_tx


class HeaderTests(unittest.TestCase):
    def test_roundtrip_and_size(self):
        h = BlockHeader(b"\x01" * 32, b"\x02" * 32, TS, 0x1E100000, nonce=42)
        data = h.to_bytes()
        self.assertEqual(len(data), BlockHeader.SIZE)
        self.assertEqual(BlockHeader.SIZE, 84)
        self.assertEqual(BlockHeader.from_bytes(data), h)
        self.assertEqual(BlockHeader.from_bytes(data).hash, h.hash)

    def test_hash_depends_on_every_field(self):
        base = BlockHeader(b"\x01" * 32, b"\x02" * 32, TS, 0x1E100000, nonce=1)
        variants = [
            BlockHeader(b"\x09" * 32, b"\x02" * 32, TS, 0x1E100000, 1),
            BlockHeader(b"\x01" * 32, b"\x09" * 32, TS, 0x1E100000, 1),
            BlockHeader(b"\x01" * 32, b"\x02" * 32, TS + 1, 0x1E100000, 1),
            BlockHeader(b"\x01" * 32, b"\x02" * 32, TS, 0x1E080000, 1),
            BlockHeader(b"\x01" * 32, b"\x02" * 32, TS, 0x1E100000, 2),
        ]
        for v in variants:
            self.assertNotEqual(v.hash, base.hash)

    def test_validation(self):
        with self.assertRaises(ValueError):
            BlockHeader(b"\x01" * 31, b"\x02" * 32, TS, 1)
        with self.assertRaises(ValueError):
            BlockHeader(b"\x01" * 32, b"\x02" * 32, TS, 1, nonce=2**32)
        with self.assertRaises(ValueError):
            BlockHeader.from_bytes(b"\x00" * 83)


class BlockTests(unittest.TestCase):
    def test_valid_block(self):
        b = make_block()
        b.check_structure()
        self.assertEqual(b.height, 1)
        self.assertEqual(b.extra_nonce, 0)
        self.assertEqual(len(b.txs), 3)

    def test_bytes_and_dict_roundtrip(self):
        b = make_block()
        self.assertEqual(Block.from_bytes(b.to_bytes()).to_bytes(), b.to_bytes())
        self.assertEqual(Block.from_dict(b.to_dict()).hash, b.hash)
        Block.from_bytes(b.to_bytes()).check_structure()

    def test_from_bytes_rejects_garbage(self):
        data = make_block().to_bytes()
        for bad in (data[:-1], data + b"\x00", data[:50], b""):
            with self.assertRaises(ValueError):
                Block.from_bytes(bad)

    def test_from_dict_checks_hash(self):
        d = make_block().to_dict()
        d["hash"] = "00" * 32
        with self.assertRaises(ValueError):
            Block.from_dict(d)

    def test_no_transactions(self):
        b = make_block()
        b.txs = []
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_first_must_be_coinbase(self):
        b = make_block()
        b.txs = [spend_tx(5), b.txs[0]]
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_second_coinbase_rejected(self):
        b = Block.create(bytes(32), [coinbase(1), coinbase(2)], 0x1E100000, timestamp=TS)
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_bad_merkle_root(self):
        b = make_block()
        b.header.merkle_root = b"\x00" * 32
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_tampered_tx_breaks_merkle(self):
        b = make_block()
        b.txs[1].timestamp += 1
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_duplicate_tx_rejected(self):
        tx = spend_tx(0)
        b = Block.create(bytes(32), [coinbase(1), tx, tx], 0x1E100000, timestamp=TS)
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_invalid_inner_tx_wrapped(self):
        bad = spend_tx(0)
        bad.inputs = bad.inputs * 2  # одинаковый вход дважды -> DoubleSpend
        b = Block.create(bytes(32), [coinbase(1), bad], 0x1E100000, timestamp=TS)
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_short_coinbase_payload(self):
        cb = coinbase(1)
        cb.payload = cb.payload[:10]
        b = Block.create(bytes(32), [cb], 0x1E100000, timestamp=TS)
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_size_limit(self):
        b = make_block()
        with mock.patch.object(params, "MAX_BLOCK_SIZE", b.size - 1):
            with self.assertRaises(InvalidBlock):
                b.check_structure()
        with mock.patch.object(params, "MAX_BLOCK_SIZE", b.size):
            b.check_structure()

    def test_wrong_version(self):
        b = make_block()
        b.header.version = 2
        with self.assertRaises(InvalidBlock):
            b.check_structure()

    def test_extra_nonce_updates_merkle_and_keeps_height(self):
        b = make_block(height=77)
        old_root, old_txid = b.header.merkle_root, b.coinbase.txid
        b.set_extra_nonce(12345)
        self.assertEqual(b.extra_nonce, 12345)
        self.assertEqual(b.height, 77)
        self.assertNotEqual(b.coinbase.txid, old_txid)
        self.assertNotEqual(b.header.merkle_root, old_root)
        b.check_structure()

    def test_coinbase_message_survives_extra_nonce(self):
        cb = coinbase(3, message=b"hello")
        b = Block.create(bytes(32), [cb], 0x1E100000, timestamp=TS)
        b.set_extra_nonce(9)
        self.assertTrue(b.coinbase.payload.endswith(b"hello"))


if __name__ == "__main__":
    unittest.main()
