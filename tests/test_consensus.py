import unittest
from unittest import mock

import consensus
import params
from amount import MAX_MONEY
from block import BlockHeader, InvalidBlock
from consensus import (
    POW_LIMIT, bits_to_target, block_reward, block_work, check_proof_of_work,
    check_timestamp, median_time_past, meets_target, next_bits, retarget,
    target_to_bits,
)

# Каноническая запись предела. GENESIS_BITS/POW_LIMIT_BITS владельца (0x1F000F00) — ненормализованный compact той же цели;
# сам консенсус это принимает, но функции bits↔цель возвращают каноническую форму 0x1E0F0000 (см. DECISIONS.md).
LIMIT_BITS = target_to_bits(consensus.POW_LIMIT)
EXPECTED = (params.RETARGET_INTERVAL - 1) * params.TARGET_BLOCK_TIME


class BitsTests(unittest.TestCase):
    def test_known_bitcoin_value(self):
        self.assertEqual(bits_to_target(0x1D00FFFF), 0xFFFF << (8 * 26))
        self.assertEqual(target_to_bits(0xFFFF << (8 * 26)), 0x1D00FFFF)

    def test_pow_limit(self):
        self.assertEqual(POW_LIMIT, 0x0F00 << (8 * 28))            # 0x1F000F00: цель сложности генезиса (выбор владельца)
        self.assertEqual(target_to_bits(POW_LIMIT), 0x1E0F0000)   # каноническая запись той же цели
        self.assertEqual(target_to_bits(POW_LIMIT), LIMIT_BITS)

    def test_roundtrip(self):
        for bits in (0x1E100000, 0x1E080000, 0x1D00FFFF, 0x1B0404CB, 0x03123456, 0x02010000):
            self.assertEqual(target_to_bits(bits_to_target(bits)), bits, hex(bits))

    def test_sign_bit_is_avoided(self):
        bits = target_to_bits(0x80 << 8 * 20)  # мантисса 0x80xxxx -> знаковый бит
        self.assertFalse(bits & 0x00800000)
        self.assertEqual(bits_to_target(bits), 0x80 << 8 * 20)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            bits_to_target(0x1D80FFFF)      # отрицательная
        with self.assertRaises(ValueError):
            bits_to_target(0xFF7FFFFF)      # переполнение
        with self.assertRaises(ValueError):
            target_to_bits(0)

    def test_block_work(self):
        self.assertEqual(block_work(LIMIT_BITS), 2**256 // (POW_LIMIT + 1))
        self.assertGreater(block_work(target_to_bits(POW_LIMIT // 2)), block_work(LIMIT_BITS))


class ProofOfWorkTests(unittest.TestCase):
    def header(self, bits, nonce=0):
        return BlockHeader(bytes(32), b"\x01" * 32, 1_700_000_000, bits, nonce)

    def test_meets_target(self):
        h = self.header(target_to_bits(2**255))
        found = next(n for n in range(1000) if meets_target(self.header(h.bits, n)))
        self.assertTrue(meets_target(self.header(h.bits, found)))

    def test_check_pow_rejects_easier_than_limit(self):
        easy = self.header(target_to_bits(2**255))
        with self.assertRaises(InvalidBlock):
            check_proof_of_work(easy)

    def test_check_pow_rejects_bad_bits(self):
        for bits in (0x1D80FFFF, 0x1E000000, 0xFF7FFFFF):
            with self.assertRaises(InvalidBlock):
                check_proof_of_work(self.header(bits))

    def test_check_pow_rejects_insufficient_work(self):
        hard = self.header(0x1D00FFFF)  # слишком тяжёлая цель для nonce=0
        with self.assertRaises(InvalidBlock):
            check_proof_of_work(hard)

    def test_check_pow_accepts_valid(self):
        with mock.patch.object(consensus, "POW_LIMIT", 2**255):
            bits = target_to_bits(2**252)
            n = next(n for n in range(10_000) if meets_target(self.header(bits, n)))
            check_proof_of_work(self.header(bits, n))


class RetargetTests(unittest.TestCase):
    def test_on_schedule_keeps_bits(self):
        self.assertEqual(retarget(0x1E080000, EXPECTED), 0x1E080000)

    def test_faster_blocks_raise_difficulty(self):
        self.assertEqual(retarget(LIMIT_BITS, EXPECTED // 2), target_to_bits(POW_LIMIT // 2))

    def test_slower_blocks_lower_difficulty_but_not_below_limit(self):
        self.assertEqual(retarget(LIMIT_BITS, EXPECTED * 2), LIMIT_BITS)
        self.assertEqual(retarget(target_to_bits(POW_LIMIT // 2), EXPECTED * 2), LIMIT_BITS)

    def test_clamped_to_factor_4(self):
        self.assertEqual(retarget(LIMIT_BITS, 1), retarget(LIMIT_BITS, EXPECTED // 4))
        self.assertEqual(retarget(LIMIT_BITS, 1), target_to_bits(POW_LIMIT // 4))
        quarter = target_to_bits(POW_LIMIT // 4)
        self.assertEqual(retarget(quarter, 10**9), LIMIT_BITS)  # x4 вверх, потолок = лимит
        self.assertEqual(retarget(0x1D100000, 10**9), 0x1D400000)

    def test_next_bits_only_queries_on_retarget_height(self):
        calls = []

        def ts(h):
            calls.append(h)
            return h * params.TARGET_BLOCK_TIME // 2

        n = params.RETARGET_INTERVAL
        self.assertEqual(next_bits(n - 1, 0x1E080000, ts), 0x1E080000)
        self.assertEqual(calls, [])
        new = next_bits(n, 0x1E080000, ts)
        self.assertEqual(calls, [0, n - 1])
        self.assertEqual(new, retarget(0x1E080000, ts(n - 1) - ts(0)))
        self.assertFalse(consensus.is_retarget_height(0))


class RewardTests(unittest.TestCase):
    def test_halving(self):
        h = params.HALVING_INTERVAL
        self.assertEqual(block_reward(0), params.INITIAL_REWARD)
        self.assertEqual(block_reward(h - 1), params.INITIAL_REWARD)
        self.assertEqual(block_reward(h), params.INITIAL_REWARD // 2)
        self.assertEqual(block_reward(2 * h), params.INITIAL_REWARD // 4)
        self.assertEqual(block_reward(100 * h), 0)

    def test_total_supply_within_max_money(self):
        total = sum(block_reward(e * params.HALVING_INTERVAL) * params.HALVING_INTERVAL
                    for e in range(70))
        self.assertLessEqual(total, MAX_MONEY)
        self.assertGreater(total, MAX_MONEY * 0.999)

    def test_total_supply_equals_max_money(self):
        total = sum(block_reward(e * params.HALVING_INTERVAL) * params.HALVING_INTERVAL
                    for e in range(70))
        self.assertEqual(total, MAX_MONEY)
        self.assertEqual(MAX_MONEY, params.HALVING_INTERVAL * (2 * params.INITIAL_REWARD - 1))
        self.assertEqual(params.INITIAL_REWARD, 2**33)
        self.assertEqual(block_reward(33 * params.HALVING_INTERVAL), 1)
        self.assertEqual(block_reward(34 * params.HALVING_INTERVAL), 0)

    def test_halving_is_five_years_at_target_time(self):
        seconds = params.HALVING_INTERVAL * params.TARGET_BLOCK_TIME
        self.assertEqual(seconds, 5 * 365 * 24 * 3600)

    def test_negative_height(self):
        with self.assertRaises(ValueError):
            block_reward(-1)


class TimeTests(unittest.TestCase):
    def test_median(self):
        self.assertEqual(median_time_past([5]), 5)
        self.assertEqual(median_time_past([1, 9, 3]), 3)
        self.assertEqual(median_time_past(list(range(100, 130))), 124)  # берутся последние 11: 119..129
        with self.assertRaises(ValueError):
            median_time_past([])

    def test_check_timestamp(self):
        prev = list(range(100, 111))  # MTP = 105
        check_timestamp(106, prev, now=200)
        with self.assertRaises(InvalidBlock):
            check_timestamp(105, prev, now=200)
        check_timestamp(200 + params.MAX_FUTURE_DRIFT, prev, now=200)
        with self.assertRaises(InvalidBlock):
            check_timestamp(201 + params.MAX_FUTURE_DRIFT, prev, now=200)
        check_timestamp(1, [], now=200)  # у генезиса нет предков


if __name__ == "__main__":
    unittest.main()
