import unittest
from unittest import mock

import blockchain
import consensus
import params
from amount import COIN
from block import Block, BlockHeader, InvalidBlock, make_coinbase
from blockchain import DUPLICATE, EXTENDED, ORPHAN, REORG, SIDE_BRANCH, Blockchain
from genesis import GENESIS_ADDRESS, make_genesis_block
from merkle import merkle_root
from miner import mine_block
from tests.helpers import ADDR, ADDR2, KEY, KEY2
from transactions import OutPoint, Transaction, TxInput, TxOutput

G_TS = 1_700_000_000
STEP = 120
NOW = G_TS + 1_000_000
EASY = 2**252


def _test_genesis():
    cb = make_coinbase(GENESIS_ADDRESS, params.INITIAL_REWARD, 0, message=b"test", timestamp=G_TS)
    header = BlockHeader(bytes(32), merkle_root([cb.txid]), G_TS, consensus.target_to_bits(EASY))
    block = Block(header, [cb])
    mine_block(block)
    return block


GENESIS = _test_genesis()


def reward(h):
    return consensus.block_reward(h)


def build(chain, parent, txs=(), *, address=ADDR, amount=None, ts=None, bits=None,
          height=None, step=STEP, message=b""):
    """Добытый блок над узлом ``parent`` (можно с намеренными ошибками)."""
    height = parent.height + 1 if height is None else height
    ts = parent.timestamp + step if ts is None else ts
    bits = chain._expected_bits(parent) if bits is None else bits
    cb = make_coinbase(address, reward(height) if amount is None else amount, height,
                       message=message, timestamp=ts)
    block = Block.create(parent.hash, [cb, *txs], bits, timestamp=ts)
    mine_block(block)
    return block


R = params.INITIAL_REWARD


def spend(block, *, to=ADDR2, amount=R - COIN, key=KEY, index=0):
    """Транзакция, тратящая выход ``index`` первой транзакции блока."""
    src = block.txs[0] if index == 0 else block.txs[index]
    tx = Transaction([TxInput(OutPoint(src.txid, 0))], [TxOutput(amount, to)], timestamp=G_TS)
    tx.sign(key)
    return tx


class ChainTestCase(unittest.TestCase):
    def setUp(self):
        for p in (
            mock.patch.object(consensus, "POW_LIMIT", EASY),
            mock.patch.object(params, "COINBASE_MATURITY", 3),
            mock.patch.object(params, "RETARGET_INTERVAL", 6),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.chain = Blockchain(GENESIS, time_func=lambda: NOW)

    def node(self, block):
        return self.chain.get_node(block.hash)

    def extend(self, n, *, address=ADDR):
        """Добавляет n блоков над вершиной; возвращает список блоков."""
        blocks = []
        for _ in range(n):
            b = build(self.chain, self.chain.tip, address=address)
            self.assertEqual(self.chain.add_block(b).status, EXTENDED)
            blocks.append(b)
        return blocks

    def snapshot(self):
        return self.chain.tip_hash, self.chain.height, self.chain.utxo.total_supply(), len(self.chain.utxo)


class BasicTests(ChainTestCase):
    def test_genesis(self):
        c = self.chain
        self.assertEqual((c.height, c.tip_hash), (0, GENESIS.hash))
        self.assertEqual(len(c.utxo), 0)  # coinbase генезиса не в UTXO
        self.assertEqual(c.chain_work, consensus.block_work(GENESIS.header.bits))
        self.assertTrue(c.is_in_active_chain(GENESIS.hash))

    def test_duplicate_block_costs_no_scrypt(self):
        """id блока — быстрый хеш: уже известный блок распознаётся до PoW-проверки (scrypt)."""
        (b,) = self.extend(1)
        with mock.patch.object(consensus, "check_proof_of_work", side_effect=AssertionError("scrypt не нужен")):
            self.assertEqual(self.chain.add_block(b).status, DUPLICATE)

    def test_default_genesis_is_valid(self):
        with mock.patch.object(consensus, "POW_LIMIT", consensus.bits_to_target(params.POW_LIMIT_BITS)):
            self.assertEqual(Blockchain().tip_hash, make_genesis_block().hash)

    def test_extend_and_balance(self):
        blocks = self.extend(3)
        self.assertEqual(self.chain.height, 3)
        self.assertEqual(self.chain.balance(ADDR), 3 * params.INITIAL_REWARD)
        self.assertEqual(self.chain.get_block_by_height(2).hash, blocks[1].hash)
        self.assertEqual(self.chain.utxo.total_supply(), sum(reward(h) for h in (1, 2, 3)))

    def test_work_accumulates(self):
        self.extend(2)
        self.assertEqual(self.chain.chain_work, 3 * consensus.block_work(GENESIS.header.bits))

    def test_duplicate(self):
        (b,) = self.extend(1)
        r = self.chain.add_block(b)
        self.assertEqual((r.status, r.height), (DUPLICATE, 1))

    def test_second_genesis_rejected(self):
        other = make_coinbase(ADDR, 1 * COIN, 0, timestamp=G_TS)
        header = BlockHeader(bytes(32), merkle_root([other.txid]), G_TS, consensus.target_to_bits(EASY))
        block = Block(header, [other])
        mine_block(block)
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(block)

    def test_coinbase_may_claim_less(self):
        b = build(self.chain, self.chain.tip, amount=reward(1) - 1)
        self.assertEqual(self.chain.add_block(b).status, EXTENDED)

    def test_template_is_acceptable(self):
        self.extend(1)
        block = self.chain.create_block_template(ADDR2, message=b"hi")
        mine_block(block)
        self.assertEqual(self.chain.add_block(block).status, EXTENDED)
        self.assertEqual(self.chain.balance(ADDR2), params.INITIAL_REWARD)


class RejectionTests(ChainTestCase):
    def rejects(self, block):
        before = self.snapshot()
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(block)
        self.assertEqual(self.snapshot(), before)

    def test_wrong_bits(self):
        self.rejects(build(self.chain, self.chain.tip, bits=consensus.target_to_bits(2**251)))

    def test_wrong_height(self):
        self.rejects(build(self.chain, self.chain.tip, height=5))

    def test_timestamp_not_after_median(self):
        self.rejects(build(self.chain, self.chain.tip, ts=G_TS))

    def test_timestamp_in_future(self):
        self.rejects(build(self.chain, self.chain.tip, ts=NOW + 3 * 3600))

    def test_coinbase_too_large(self):
        self.rejects(build(self.chain, self.chain.tip, amount=reward(1) + 1))

    def test_bad_proof_of_work(self):
        b = build(self.chain, self.chain.tip)
        target = consensus.bits_to_target(b.header.bits)
        for nonce in range(1000):
            b.header.nonce = nonce
            if consensus.hash_to_int(b.header.pow_hash) > target:
                break
        self.rejects(b)

    def test_merkle_mismatch(self):
        b = build(self.chain, self.chain.tip)
        b.header.merkle_root = bytes(32)
        self.rejects(b)

    def test_known_invalid_block_stays_invalid(self):
        b = build(self.chain, self.chain.tip, amount=reward(1) + 1)
        self.rejects(b)
        self.rejects(b)  # повторно — снова ошибка, а не DUPLICATE

    def test_child_of_invalid_block_rejected(self):
        bad = build(self.chain, self.chain.tip, amount=reward(1) + 1)
        self.rejects(bad)
        child = build(self.chain, self.node(bad), height=2)
        self.rejects(child)


class TransactionTests(ChainTestCase):
    def test_spend_after_maturity_and_fee(self):
        a = self.extend(3)
        tx = spend(a[0])                      # комиссия 1 ARC
        block = build(self.chain, self.chain.tip, [tx], amount=reward(4) + COIN)
        self.assertEqual(self.chain.add_block(block).status, EXTENDED)
        self.assertEqual(self.chain.balance(ADDR2), R - COIN)
        self.assertEqual(self.chain.balance(ADDR), 2 * params.INITIAL_REWARD + reward(4) + COIN)
        self.assertEqual(self.chain.utxo.total_supply(), sum(reward(h) for h in (1, 2, 3, 4)))

    def test_immature_coinbase_rejected(self):
        a = self.extend(2)
        block = build(self.chain, self.chain.tip, [spend(a[0])])  # возраст 2 < 3
        before = self.snapshot()
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(block)
        self.assertEqual(self.snapshot(), before)

    def test_coinbase_cannot_claim_more_than_fees(self):
        a = self.extend(3)
        block = build(self.chain, self.chain.tip, [spend(a[0])], amount=reward(4) + COIN + 1)
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(block)

    def test_double_spend_in_block(self):
        a = self.extend(3)
        block = build(self.chain, self.chain.tip, [spend(a[0]), spend(a[0], amount=R - 2 * COIN)])
        before = self.snapshot()
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(block)
        self.assertEqual(self.snapshot(), before)

    def test_unknown_input_rejected(self):
        self.extend(3)
        tx = Transaction([TxInput(OutPoint(bytes([9]) * 32, 0))], [TxOutput(COIN, ADDR2)], timestamp=G_TS)
        tx.sign(KEY)
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(build(self.chain, self.chain.tip, [tx]))

    def test_bad_signature_rejected(self):
        a = self.extend(3)
        tx = spend(a[0], key=KEY2)  # чужой ключ
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(build(self.chain, self.chain.tip, [tx]))

    def test_spend_output_created_in_same_block(self):
        a = self.extend(3)
        tx1 = spend(a[0])
        tx2 = Transaction([TxInput(OutPoint(tx1.txid, 0))], [TxOutput(R - 2 * COIN, ADDR)], timestamp=G_TS)
        tx2.sign(KEY2)
        block = build(self.chain, self.chain.tip, [tx1, tx2], amount=reward(4) + 2 * COIN)
        self.assertEqual(self.chain.add_block(block).status, EXTENDED)
        self.assertEqual(self.chain.balance(ADDR2), 0)


class ForkTests(ChainTestCase):
    def test_side_branch_then_reorg(self):
        a = self.extend(2)                                     # g-a1-a2 (ADDR)
        g = self.chain.get_node(GENESIS.hash)
        b1 = build(self.chain, g, address=ADDR2)
        self.assertEqual(self.chain.add_block(b1).status, SIDE_BRANCH)
        b2 = build(self.chain, self.node(b1), address=ADDR2)
        self.assertEqual(self.chain.add_block(b2).status, SIDE_BRANCH)   # равная работа — не отбираем
        self.assertEqual(self.chain.tip_hash, a[1].hash)
        b3 = build(self.chain, self.node(b2), address=ADDR2)
        r = self.chain.add_block(b3)
        self.assertEqual(r.status, REORG)
        self.assertEqual(r.reorg.disconnected, [a[1].hash, a[0].hash])
        self.assertEqual(r.reorg.connected, [b1.hash, b2.hash, b3.hash])
        self.assertEqual(self.chain.tip_hash, b3.hash)
        self.assertEqual(self.chain.balance(ADDR), 0)
        self.assertEqual(self.chain.balance(ADDR2), 3 * params.INITIAL_REWARD)
        self.assertFalse(self.chain.is_in_active_chain(a[0].hash))
        self.assertTrue(self.chain.is_in_active_chain(b2.hash))

    def test_reorg_back_and_forth(self):
        a = self.extend(1)
        g = self.chain.get_node(GENESIS.hash)
        b1 = build(self.chain, g, address=ADDR2)
        self.chain.add_block(b1)
        b2 = build(self.chain, self.node(b1), address=ADDR2)
        self.assertEqual(self.chain.add_block(b2).status, REORG)
        a2 = build(self.chain, self.node(a[0]), address=ADDR)
        self.assertEqual(self.chain.add_block(a2).status, SIDE_BRANCH)
        a3 = build(self.chain, self.node(a2), address=ADDR)
        self.assertEqual(self.chain.add_block(a3).status, REORG)
        self.assertEqual(self.chain.tip_hash, a3.hash)
        self.assertEqual(self.chain.balance(ADDR), 3 * params.INITIAL_REWARD)
        self.assertEqual(self.chain.balance(ADDR2), 0)

    def test_reorg_restores_spent_outputs(self):
        a = self.extend(4)                                     # a1..a4
        tx = spend(a[0])
        a5 = build(self.chain, self.chain.tip, [tx], amount=reward(5) + COIN)
        self.assertEqual(self.chain.add_block(a5).status, EXTENDED)
        self.assertEqual(self.chain.balance(ADDR2), R - COIN)
        # ветка от a3: b4, b5, b6 длиннее на один блок
        parent = self.node(a[2])
        for _ in range(3):
            b = build(self.chain, parent, address=ADDR2)
            r = self.chain.add_block(b)
            parent = self.node(b)
        self.assertEqual(r.status, REORG)
        self.assertEqual(self.chain.balance(ADDR), 3 * params.INITIAL_REWARD)   # a1..a3, a1 снова не потрачен
        self.assertEqual(self.chain.balance(ADDR2), 3 * params.INITIAL_REWARD)  # только награды b4..b6
        self.assertIn(OutPoint(a[0].txs[0].txid, 0), self.chain.utxo)

    def test_failed_reorg_rolls_back(self):
        a = self.extend(3)
        before = self.snapshot()
        g = self.chain.get_node(GENESIS.hash)
        b1 = build(self.chain, g, address=ADDR2)
        bad_tx = Transaction([TxInput(OutPoint(bytes([9]) * 32, 0))], [TxOutput(COIN, ADDR2)], timestamp=G_TS)
        bad_tx.sign(KEY)
        self.assertEqual(self.chain.add_block(b1).status, SIDE_BRANCH)
        b2 = build(self.chain, self.node(b1), [bad_tx], address=ADDR2)
        self.assertEqual(self.chain.add_block(b2).status, SIDE_BRANCH)   # tx проверяются при подключении
        b3 = build(self.chain, self.node(b2), address=ADDR2)
        self.assertEqual(self.chain.add_block(b3).status, SIDE_BRANCH)
        b4 = build(self.chain, self.node(b3), address=ADDR2)
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(b4)                                      # b4 «обгоняет», но b2 плох
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(self.chain.is_in_active_chain(a[2].hash))
        self.assertIsNotNone(self.node(b2).invalid)
        with self.assertRaises(InvalidBlock):                              # потомки плохого блока — тоже
            self.chain.add_block(build(self.chain, self.node(b4), address=ADDR2))
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(b4)                                       # повтор известного плохого

    def test_chain_continues_after_failed_reorg(self):
        self.test_failed_reorg_rolls_back()
        nxt = build(self.chain, self.chain.tip)
        self.assertEqual(self.chain.add_block(nxt).status, EXTENDED)


class OrphanTests(ChainTestCase):
    def test_orphan_connected_when_parent_arrives(self):
        b1 = build(self.chain, self.chain.tip)
        b2 = build(self.chain, self.node_stub(b1), height=2)
        self.assertEqual(self.chain.add_block(b2).status, ORPHAN)
        self.assertEqual(self.chain.orphan_count, 1)
        self.assertTrue(self.chain.is_orphan(b2.hash))
        r = self.chain.add_block(b1)
        self.assertEqual(r.status, EXTENDED)
        self.assertEqual([o.block_hash for o in r.connected_orphans], [b2.hash])
        self.assertEqual((self.chain.height, self.chain.orphan_count), (2, 0))

    def node_stub(self, block):
        """Узел-заглушка для построения потомка блока, которого в цепи ещё нет."""
        return blockchain.BlockNode(block.hash, block, self.chain.tip, 1, 0, 0)

    def test_orphans_arriving_in_reverse_order(self):
        b1 = build(self.chain, self.chain.tip)
        n1 = self.node_stub(b1)
        b2 = build(self.chain, n1, height=2)
        n2 = blockchain.BlockNode(b2.hash, b2, n1, 2, 0, 0)
        b3 = build(self.chain, n2, height=3)
        self.assertEqual(self.chain.add_block(b3).status, ORPHAN)
        self.assertEqual(self.chain.add_block(b2).status, ORPHAN)
        r = self.chain.add_block(b1)
        self.assertEqual(len(r.connected_orphans), 2)
        self.assertEqual(self.chain.tip_hash, b3.hash)

    def test_duplicate_orphan(self):
        b1 = build(self.chain, self.chain.tip)
        b2 = build(self.chain, self.node_stub(b1), height=2)
        self.chain.add_block(b2)
        self.assertEqual(self.chain.add_block(b2).status, DUPLICATE)
        self.assertEqual(self.chain.orphan_count, 1)

    def test_orphan_pool_is_capped(self):
        with mock.patch.object(blockchain, "MAX_ORPHAN_BLOCKS", 3):
            for i in range(5):
                cb = make_coinbase(ADDR, COIN, 1, extra_nonce=i, timestamp=G_TS)
                b = Block.create(bytes([i + 1]) * 32, [cb], consensus.target_to_bits(EASY), timestamp=G_TS)
                mine_block(b)
                self.assertEqual(self.chain.add_block(b).status, ORPHAN)
            self.assertEqual(self.chain.orphan_count, 3)

    def test_orphan_with_bad_pow_not_stored(self):
        cb = make_coinbase(ADDR, COIN, 1, timestamp=G_TS)
        b = Block.create(bytes([5]) * 32, [cb], consensus.target_to_bits(EASY), timestamp=G_TS)
        target = consensus.bits_to_target(b.header.bits)
        for nonce in range(1000):
            b.header.nonce = nonce
            if consensus.hash_to_int(b.header.pow_hash) > target:
                break
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(b)
        self.assertEqual(self.chain.orphan_count, 0)

    def test_orphans_of_invalid_parent_are_dropped(self):
        bad = build(self.chain, self.chain.tip, amount=reward(1) + 1)
        child = build(self.chain, self.node_stub(bad), height=2)
        self.assertEqual(self.chain.add_block(child).status, ORPHAN)
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(bad)
        self.assertEqual(self.chain.orphan_count, 0)


class RetargetTests(ChainTestCase):
    def test_bits_unchanged_at_target_spacing(self):
        self.extend(6)   # блок 6 — высота пересчёта; интервалы ровно 120 с
        self.assertEqual(self.chain.tip.header.bits, GENESIS.header.bits)

    def test_fast_blocks_raise_difficulty(self):
        for _ in range(5):
            b = build(self.chain, self.chain.tip, step=30)
            self.chain.add_block(b)
        first, last = self.chain.get_block_by_height(0), self.chain.get_block_by_height(5)
        expected = consensus.retarget(last.header.bits, last.header.timestamp - first.header.timestamp)
        self.assertNotEqual(expected, last.header.bits)
        # блок 6 со старыми bits — недействителен
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(build(self.chain, self.chain.tip, step=30, bits=last.header.bits))
        ok = build(self.chain, self.chain.tip, step=30)
        self.assertEqual(ok.header.bits, expected)
        self.assertEqual(self.chain.add_block(ok).status, EXTENDED)
        self.assertGreater(self.chain.chain_work, 7 * consensus.block_work(GENESIS.header.bits))


if __name__ == "__main__":
    unittest.main()
