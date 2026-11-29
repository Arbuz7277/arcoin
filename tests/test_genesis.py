import unittest

import crypto_utils as cu
import params
from consensus import check_proof_of_work
from genesis import GENESIS_ADDRESS, make_genesis_block

# Фиксируем хеш: любое случайное изменение формата или параметров сломает тест.
GENESIS_HASH = "c9a181c08ba3c2cabbe96320659d65e752abe6ff0d971ffe90d10412bec69637"   # id (double SHA-256)
GENESIS_POW_HASH = "00002db1083081ee083baea0eccb898d629f7e23da3aef463723025ad154fd6e"  # scrypt (params: bits 0x1F00F000, nonce 53079)


class GenesisTests(unittest.TestCase):
    def test_structure(self):
        g = make_genesis_block()
        g.check_structure()
        self.assertEqual(g.height, 0)
        self.assertEqual(g.header.prev_hash, bytes(32))
        self.assertEqual(len(g.txs), 1)
        self.assertEqual(g.coinbase.outputs[0].amount, params.INITIAL_REWARD)

    def test_proof_of_work_is_valid(self):
        check_proof_of_work(make_genesis_block().header)

    def test_id_is_double_sha256_and_pow_is_scrypt(self):
        import hashlib
        g = make_genesis_block()
        data = g.header.to_bytes()
        self.assertEqual(g.hash, hashlib.sha256(hashlib.sha256(data).digest()).digest())
        self.assertEqual(g.header.pow_hash, hashlib.scrypt(data, salt=data, n=1024, r=1, p=1, dklen=32))
        self.assertNotEqual(g.hash, g.header.pow_hash)

    def test_deterministic(self):
        self.assertEqual(make_genesis_block().to_bytes(), make_genesis_block().to_bytes())

    def test_pinned_hash(self):
        g = make_genesis_block()
        self.assertEqual(g.hash_hex, GENESIS_HASH)
        self.assertEqual(g.header.pow_hash.hex(), GENESIS_POW_HASH)

    def test_burn_address(self):
        self.assertTrue(cu.is_valid_address(GENESIS_ADDRESS))
        self.assertEqual(cu.address_to_hash160(GENESIS_ADDRESS), bytes(20))


if __name__ == "__main__":
    unittest.main()
