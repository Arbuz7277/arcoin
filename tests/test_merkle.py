import unittest

from merkle import merkle_root

A, B, C, D = (bytes([i]) * 32 for i in range(1, 5))


class MerkleTests(unittest.TestCase):
    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            merkle_root([])

    def test_deterministic_and_32_bytes(self):
        self.assertEqual(merkle_root([A, B, C]), merkle_root([A, B, C]))
        self.assertEqual(len(merkle_root([A])), 32)

    def test_order_matters(self):
        self.assertNotEqual(merkle_root([A, B]), merkle_root([B, A]))

    def test_content_matters(self):
        self.assertNotEqual(merkle_root([A, B, C]), merkle_root([A, B, D]))

    def test_no_duplicate_last_mutation(self):
        # CVE-2012-2459: в биткоине [a,b,c] и [a,b,c,c] дают один корень
        self.assertNotEqual(merkle_root([A, B, C]), merkle_root([A, B, C, C]))
        self.assertNotEqual(merkle_root([A]), merkle_root([A, A]))

    def test_leaf_is_not_raw_txid(self):
        self.assertNotEqual(merkle_root([A]), A)


if __name__ == "__main__":
    unittest.main()
