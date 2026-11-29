"""Правила цепи, нужные сети: защита от time warp, проверка заголовков, локатор, лимит сирот."""

import unittest
from unittest import mock

import blockchain
import consensus
import params
from block import Block, BlockHeader, InvalidBlock, make_coinbase
from blockchain import ORPHAN, Blockchain
from genesis import GENESIS_ADDRESS
from miner import mine_block
from tests.test_blockchain import EASY, GENESIS, NOW, STEP, build
from tests.helpers import ADDR


class NetConsensusCase(unittest.TestCase):
    def setUp(self):
        for p in (
            mock.patch.object(consensus, "POW_LIMIT", EASY),
            mock.patch.object(params, "COINBASE_MATURITY", 3),
            mock.patch.object(params, "RETARGET_INTERVAL", 6),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.chain = Blockchain(GENESIS, time_func=lambda: NOW)

    def extend(self, n, **kw):
        for _ in range(n):
            self.chain.add_block(build(self.chain, self.chain.tip, **kw))

    # ------------------------------------------------------------ time warp

    def _chain_with_far_future_block5(self):
        self.extend(4)
        far = build(self.chain, self.chain.tip, step=3000)         # блок 5 с меткой на 3000 с позже родителя
        self.chain.add_block(far)
        return self.chain.tip

    def test_timewarp_first_block_of_period_cannot_go_back(self):
        parent = self._chain_with_far_future_block5()
        bad = build(self.chain, parent, ts=parent.timestamp - params.MAX_TIMEWARP - 1)
        with self.assertRaises(InvalidBlock) as ctx:
            self.chain.add_block(bad)
        self.assertIn("Time warp", str(ctx.exception))

    def test_timewarp_boundary_is_allowed(self):
        parent = self._chain_with_far_future_block5()
        ok = build(self.chain, parent, ts=parent.timestamp - params.MAX_TIMEWARP)
        self.chain.add_block(ok)
        self.assertEqual(self.chain.height, 6)

    def test_timewarp_rule_only_on_retarget_heights(self):
        self.extend(2)
        parent = self.chain.tip   # высота 2, не высота пересчёта; метка может быть «позади» родителя, если выше MTP
        far = build(self.chain, parent, step=3000)
        self.chain.add_block(far)
        nxt = build(self.chain, self.chain.tip, ts=self.chain.tip.timestamp - 2000)
        self.chain.add_block(nxt)
        self.assertEqual(self.chain.height, 4)

    # ------------------------------------------------------------ валидация заголовков

    def _headers(self, n):
        self.extend(n)
        return [self.chain.get_block_by_height(h).header for h in range(1, n + 1)]

    def _fresh(self):
        return Blockchain(GENESIS, time_func=lambda: NOW)

    def test_valid_headers_return_hashes_and_work(self):
        headers = self._headers(8)           # проходит границу пересчёта (высота 6)
        other = self._fresh()
        hashes, work = other.validate_headers(headers)
        self.assertEqual(hashes, [self.chain.get_block_by_height(h).hash for h in range(1, 9)])
        self.assertEqual(work, self.chain.chain_work)

    def test_empty_headers(self):
        self.assertEqual(self._fresh().validate_headers([])[0], [])

    def test_unknown_parent(self):
        headers = self._headers(3)
        with self.assertRaises(KeyError):
            self._fresh().validate_headers(headers[1:])

    def test_broken_linkage(self):
        headers = self._headers(4)
        with self.assertRaises(InvalidBlock):
            self._fresh().validate_headers([headers[0], headers[2]])

    def test_wrong_bits_rejected_cheaply(self):
        headers = self._headers(2)
        bad = BlockHeader(headers[0].prev_hash, headers[0].merkle_root, headers[0].timestamp,
                          headers[0].bits - 1, headers[0].nonce)
        other = self._fresh()
        with mock.patch.object(consensus, "check_proof_of_work", side_effect=AssertionError("scrypt не должен считаться")):
            with self.assertRaises(InvalidBlock):
                other.validate_headers([bad])

    def test_bad_pow_rejected(self):
        headers = self._headers(1)
        h = headers[0]
        bad = None
        for nonce in range(1000):
            cand = BlockHeader(h.prev_hash, h.merkle_root, h.timestamp, h.bits, nonce)
            if consensus.hash_to_int(cand.pow_hash) > EASY:
                bad = cand
                break
        self.assertIsNotNone(bad)
        with self.assertRaises(InvalidBlock):
            self._fresh().validate_headers([bad])

    def test_future_timestamp_is_a_distinct_error(self):
        headers = self._headers(1)
        h = headers[0]
        bad = BlockHeader(h.prev_hash, h.merkle_root, NOW + params.MAX_FUTURE_DRIFT + 10, h.bits, h.nonce)
        with self.assertRaises(consensus.FutureBlock):
            self._fresh().validate_headers([bad])

    def test_timewarp_in_headers(self):
        self.extend(4)
        self.chain.add_block(build(self.chain, self.chain.tip, step=3000))
        parent = self.chain.tip
        headers = [self.chain.get_block_by_height(h).header for h in range(1, 6)]
        h6 = build(self.chain, parent, ts=parent.timestamp - params.MAX_TIMEWARP - 1, bits=self.chain._expected_bits(parent)).header
        with self.assertRaises(InvalidBlock):
            self._fresh().validate_headers(headers + [h6])

    # ------------------------------------------------------------ локатор и заголовки по локатору

    def test_locator_shape(self):
        self.extend(30)
        loc = self.chain.locator()
        self.assertEqual(loc[0], self.chain.tip_hash)
        self.assertEqual(loc[-1], self.chain.genesis_hash)
        self.assertLess(len(loc), 30)

    def test_headers_after_locator(self):
        self.extend(10)
        mid = self.chain.get_block_by_height(4).hash
        out = self.chain.headers_after([bytes(32), mid])
        self.assertEqual(len(out), 6)
        self.assertEqual(out[0].prev_hash, mid)
        self.assertEqual(len(self.chain.headers_after([mid], limit=2)), 2)
        self.assertEqual(len(self.chain.headers_after([b"\x01" * 32])), 10)   # неизвестный локатор — с генезиса
        stop = self.chain.get_block_by_height(7).hash
        self.assertEqual(self.chain.headers_after([mid], stop=stop)[-1].hash, stop)

    # ------------------------------------------------------------ сироты: лимит по байтам

    def _orphan(self, n):
        cb = make_coinbase(ADDR, 1, 5, message=bytes([n]) * 400, timestamp=NOW - 1000 + n)
        block = Block.create(bytes([n + 1]) * 32, [cb], consensus.target_to_bits(EASY), timestamp=NOW - 1000 + n)
        mine_block(block)
        return block

    def test_orphan_pool_is_bounded_in_bytes(self):
        size = self._orphan(0).size
        with mock.patch.object(blockchain, "MAX_ORPHAN_BYTES", size * 2 + 10):
            for n in range(10):
                self.assertEqual(self.chain.add_block(self._orphan(n)).status, ORPHAN)
            self.assertLessEqual(self.chain.orphan_bytes, size * 2 + 10)
            self.assertEqual(self.chain.orphan_count, 2)

    def test_orphan_bytes_return_to_zero_when_adopted(self):
        parent = build(self.chain, self.chain.tip)
        child_chain = Blockchain(GENESIS, time_func=lambda: NOW)
        child_chain.add_block(parent)
        child = build(child_chain, child_chain.tip)
        self.assertEqual(self.chain.add_block(child).status, ORPHAN)
        self.assertGreater(self.chain.orphan_bytes, 0)
        self.chain.add_block(parent)
        self.assertEqual(self.chain.orphan_bytes, 0)
        self.assertEqual(self.chain.height, 2)
