import unittest
from unittest import mock

import miner
from consensus import meets_target, target_to_bits
from tests.helpers import make_block

BITS = target_to_bits(2**252)  # ~1 успех на 16 попыток


class MinerTests(unittest.TestCase):
    def test_mines_valid_block(self):
        b = make_block(bits=BITS)
        self.assertTrue(miner.mine_block(b))
        self.assertTrue(meets_target(b.header))
        b.check_structure()

    def test_stop_callback(self):
        b = make_block(bits=0x1D00FFFF)  # практически недостижимо
        calls = []
        self.assertFalse(miner.mine_block(b, should_stop=lambda: calls.append(1) or True))
        self.assertEqual(len(calls), 1)

    def test_extra_nonce_rollover(self):
        b = make_block(bits=BITS)
        with mock.patch.object(miner, "NONCE_SPACE", 1):  # одна попытка на extra_nonce
            self.assertTrue(miner.mine_block(b))
        self.assertGreater(b.extra_nonce, 0)
        self.assertTrue(meets_target(b.header))
        b.check_structure()  # корень Меркла пересчитан

    def test_update_time(self):
        b = make_block(bits=BITS)
        old = b.header.timestamp
        with mock.patch.object(miner, "NONCE_SPACE", 1):
            miner.mine_block(b, update_time=True)
        self.assertGreater(b.header.timestamp, old)


if __name__ == "__main__":
    unittest.main()
