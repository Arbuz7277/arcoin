import unittest
from fractions import Fraction
from unittest import mock

import consensus
import params
from amount import COIN
from blockchain import EXTENDED, REORG, Blockchain
from mempool import Mempool, MempoolPolicy, TxRejected
from miner import mine_block
from tests.helpers import ADDR, ADDR2, KEY, KEY2
from tests.test_blockchain import G_TS, GENESIS, NOW, R, build, reward, spend
from transactions import OutPoint, Transaction, TxInput, TxOutput


def spend_fee(block, fee, *, to=ADDR2, key=KEY):
    """Тратит coinbase блока, оставляя комиссию ``fee``."""
    return spend(block, amount=R - fee, to=to, key=key)


def child_of(tx, fee, *, to=ADDR, key=KEY2, ts=G_TS):
    """Тратит единственный выход ``tx``."""
    t = Transaction([TxInput(OutPoint(tx.txid, 0))], [TxOutput(tx.outputs[0].amount - fee, to)], timestamp=ts)
    t.sign(key)
    return t


class MempoolTestCase(unittest.TestCase):
    def setUp(self):
        for p in (
            mock.patch.object(consensus, "POW_LIMIT", 2**252),
            mock.patch.object(params, "COINBASE_MATURITY", 3),
            mock.patch.object(params, "RETARGET_INTERVAL", 6),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.now = NOW
        self.chain = Blockchain(GENESIS, time_func=lambda: NOW)
        self.pool = Mempool(self.chain, time_func=lambda: self.now)
        self.blocks = []

    def mine(self, n=1, txs=(), address=ADDR, amount=None):
        out = []
        for _ in range(n):
            b = build(self.chain, self.chain.tip, txs, address=address, amount=amount)
            self.assertEqual(self.chain.add_block(b).status, EXTENDED)
            out.append(b)
            txs = ()
        self.blocks += out
        return out

    def rejected(self, tx, code):
        with self.assertRaises(TxRejected) as cm:
            self.pool.add(tx)
        self.assertEqual(cm.exception.code, code)

    def with_policy(self, **kw):
        self.pool = Mempool(self.chain, MempoolPolicy(**kw), time_func=lambda: self.now)


class AcceptanceTests(MempoolTestCase):
    def test_accepts_valid_transaction(self):
        a = self.mine(4)
        tx = spend_fee(a[0], COIN)
        e = self.pool.add(tx)
        self.assertEqual((e.fee, e.txid), (COIN, tx.txid))
        self.assertEqual(e.size, len(tx.to_bytes()))
        self.assertEqual(e.fee_rate, Fraction(COIN, e.size))
        self.assertIn(tx.txid, self.pool)
        self.assertEqual((len(self.pool), self.pool.total_bytes), (1, e.size))

    def test_duplicate(self):
        a = self.mine(4)
        tx = spend_fee(a[0], COIN)
        self.pool.add(tx)
        self.rejected(tx, "duplicate")

    def test_coinbase_rejected(self):
        self.rejected(self.mine(1)[0].txs[0], "coinbase")

    def test_missing_inputs(self):
        self.mine(4)
        tx = Transaction([TxInput(OutPoint(bytes([9]) * 32, 0))], [TxOutput(COIN, ADDR2)], timestamp=G_TS)
        tx.sign(KEY)
        self.rejected(tx, "missing_inputs")

    def test_immature_coinbase(self):
        a = self.mine(2)                      # следующий блок 3, возраст a1 = 2 < 3
        self.rejected(spend_fee(a[0], COIN), "immature")
        self.mine(1)                          # следующий блок 4: возраст 3
        self.pool.add(spend_fee(a[0], COIN))

    def test_bad_signature(self):
        a = self.mine(4)
        self.rejected(spend_fee(a[0], COIN, key=KEY2), "invalid")

    def test_overspend(self):
        a = self.mine(4)
        self.rejected(spend(a[0], amount=R + 1), "invalid")

    def test_conflict_with_pool(self):
        a = self.mine(4)
        self.pool.add(spend_fee(a[0], COIN))
        self.rejected(spend_fee(a[0], 2 * COIN), "conflict")

    def test_low_fee(self):
        a = self.mine(4)
        self.rejected(spend_fee(a[0], 5), "low_fee")
        self.with_policy(min_fee_rate=0)
        self.pool.add(spend_fee(a[0], 0 + 1))

    def test_fee_rate_threshold_is_per_byte(self):
        a = self.mine(4)
        size = len(spend_fee(a[0], 1).to_bytes())
        self.with_policy(min_fee_rate=10)
        self.rejected(spend_fee(a[0], 10 * size - 1), "low_fee")
        self.pool.add(spend_fee(a[0], 10 * size))

    def test_dust_output(self):
        a = self.mine(4)
        self.rejected(spend(a[0], amount=999), "dust")

    def test_too_large(self):
        a = self.mine(4)
        self.with_policy(max_tx_size=100)
        self.rejected(spend_fee(a[0], COIN), "too_large")

    def test_future_timestamp(self):
        a = self.mine(4)
        tx = Transaction([TxInput(OutPoint(a[0].txs[0].txid, 0))], [TxOutput(R - COIN, ADDR2)],
                         timestamp=NOW + 3 * 3600)
        tx.sign(KEY)
        self.rejected(tx, "future")


class ChainOfTransactionsTests(MempoolTestCase):
    def test_child_spends_unconfirmed_parent(self):
        a = self.mine(4)
        parent = spend_fee(a[0], COIN)
        child = child_of(parent, COIN)
        self.pool.add(parent)
        e = self.pool.add(child)
        self.assertEqual(e.parents, {parent.txid})
        self.assertEqual(self.pool.get(parent.txid).children, {child.txid})

    def test_child_without_parent_rejected(self):
        a = self.mine(4)
        self.rejected(child_of(spend_fee(a[0], COIN), COIN), "missing_inputs")

    def test_ancestor_limit(self):
        a = self.mine(4)
        self.with_policy(max_ancestors=2)
        t1 = spend_fee(a[0], COIN)
        t2 = child_of(t1, COIN)
        t3 = child_of(t2, COIN, key=KEY)
        self.pool.add(t1)
        self.pool.add(t2)
        self.rejected(t3, "too_many_ancestors")

    def test_descendant_limit(self):
        a = self.mine(4)
        self.with_policy(max_descendants=2)
        t1 = spend_fee(a[0], COIN)
        t2 = child_of(t1, COIN)
        t3 = child_of(t2, COIN, key=KEY)
        self.pool.add(t1)
        self.pool.add(t2)
        self.rejected(t3, "too_many_descendants")

    def test_remove_recursive(self):
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        t2 = child_of(t1, COIN)
        self.pool.add(t1)
        self.pool.add(t2)
        self.assertEqual(self.pool.remove(t1.txid), [t1.txid, t2.txid])
        self.assertEqual((len(self.pool), self.pool.total_bytes), (0, 0))
        self.assertIsNone(self.pool.spender_of(OutPoint(a[0].txs[0].txid, 0)))

    def test_remove_nonrecursive_keeps_child(self):
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        t2 = child_of(t1, COIN)
        self.pool.add(t1)
        self.pool.add(t2)
        self.pool.remove(t1.txid, recursive=False)
        self.assertEqual(list(self.pool._entries), [t2.txid])
        self.assertEqual(self.pool.get(t2.txid).parents, set())


class ChainSyncTests(MempoolTestCase):
    def test_confirmed_tx_removed_child_stays(self):
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        t2 = child_of(t1, COIN)
        self.pool.add(t1)
        self.pool.add(t2)
        self.mine(1, [t1], amount=reward(5) + COIN)
        self.pool.sync()
        self.assertEqual(list(self.pool._entries), [t2.txid])
        self.assertEqual(self.pool.get(t2.txid).parents, set())

    def test_conflicting_tx_removed_with_descendants(self):
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        t1_child = child_of(t1, COIN)
        self.pool.add(t1)
        self.pool.add(t1_child)
        rival = spend_fee(a[0], 2 * COIN, to=ADDR)          # другая трата того же выхода
        self.mine(1, [rival], amount=reward(5) + 2 * COIN)
        self.pool.sync()
        self.assertEqual(len(self.pool), 0)

    def test_reorg_returns_transactions(self):
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        self.mine(1, [t1], amount=reward(5) + COIN)
        t2 = child_of(t1, COIN)                              # трата выхода уже подтверждённой t1
        self.pool.add(t2)
        self.assertEqual(len(self.pool), 1)
        parent = self.chain.get_node(a[2].hash)              # ветка от a3: b4, b5, b6
        for _ in range(3):
            b = build(self.chain, parent, address=ADDR2)
            r = self.chain.add_block(b)
            parent = self.chain.get_node(b.hash)
        self.assertEqual(r.status, REORG)
        self.pool.sync()
        self.assertEqual(set(self.pool._entries), {t1.txid, t2.txid})      # t1 вернулась, t2 пережила
        self.assertEqual(self.pool.get(t2.txid).parents, {t1.txid})

    def test_reorg_drops_txs_that_became_invalid(self):
        a = self.mine(4)
        self.mine(1, [spend_fee(a[0], COIN)], amount=reward(5) + COIN)
        # трата выхода a4 (созревает к блоку 7); после реорганизации a4 исчезнет
        self.mine(2)
        tx = spend_fee(a[3], COIN)
        self.pool.add(tx)
        parent = self.chain.get_node(a[2].hash)
        for _ in range(5):
            b = build(self.chain, parent, address=ADDR2)
            self.chain.add_block(b)
            parent = self.chain.get_node(b.hash)
        self.pool.sync()
        self.assertNotIn(tx.txid, self.pool)

    def test_add_syncs_automatically(self):
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        self.pool.add(t1)
        self.mine(1, [t1], amount=reward(5) + COIN)
        self.rejected(t1, "missing_inputs")                   # add() сам заметил новый блок
        self.assertEqual(len(self.pool), 0)


class SelectionTests(MempoolTestCase):
    def test_orders_by_fee_rate(self):
        a = self.mine(6)
        low, mid, high = (spend_fee(a[0], 10_000), spend_fee(a[1], 50_000), spend_fee(a[2], 200_000))
        for t in (low, mid, high):
            self.pool.add(t)
        self.assertEqual([e.txid for e in self.pool.entries()], [high.txid, mid.txid, low.txid])
        one = self.pool.select_transactions(max_bytes=self.pool.get(high.txid).size + 4)
        self.assertEqual([t.txid for t in one], [high.txid])           # влезает один — самый дорогой

    def test_cpfp_package_beats_medium_tx(self):
        a = self.mine(6)
        parent = spend_fee(a[0], 300)                                    # дешёвый родитель
        child = child_of(parent, 1_000_000)                              # очень дорогой потомок
        medium = spend_fee(a[1], 100_000)
        for t in (parent, child, medium):
            self.pool.add(t)
        sizes = [self.pool.get(t.txid).size + 4 for t in (parent, child)]
        picked = self.pool.select_transactions(max_bytes=sum(sizes))
        self.assertEqual([t.txid for t in picked], [parent.txid, child.txid])   # предок раньше потомка

    def test_budget_respected(self):
        a = self.mine(6)
        txs = [spend_fee(a[i], 10_000 * (i + 1)) for i in range(3)]
        for t in txs:
            self.pool.add(t)
        size = self.pool.get(txs[0].txid).size + 4
        self.assertEqual(len(self.pool.select_transactions(max_bytes=2 * size)), 2)
        self.assertEqual(self.pool.select_transactions(max_bytes=size - 1), [])

    def test_template_is_accepted_and_pool_empties(self):
        a = self.mine(6)
        t1, t2 = spend_fee(a[0], 70_000), spend_fee(a[1], 30_000)
        child = child_of(t1, 5_000)
        for t in (t1, t2, child):
            self.pool.add(t)
        block = self.pool.create_block_template(ADDR2, message=b"pool")
        self.assertEqual({t.txid for t in block.txs[1:]}, {t1.txid, t2.txid, child.txid})
        self.assertEqual(block.txs[0].total_output, reward(block.height) + 105_000)
        mine_block(block)
        self.assertEqual(self.chain.add_block(block).status, EXTENDED)
        self.pool.sync()
        self.assertEqual(len(self.pool), 0)
        self.assertEqual(self.chain.balance(ADDR2), (R - 30_000) + reward(block.height) + 105_000)

    def test_empty_pool_template(self):
        self.mine(1)
        block = self.pool.create_block_template(ADDR2)
        self.assertEqual(len(block.txs), 1)


class LimitsTests(MempoolTestCase):
    def test_eviction_of_cheapest(self):
        a = self.mine(6)
        size = len(spend_fee(a[0], 1).to_bytes())
        self.with_policy(max_pool_bytes=2 * size + 10)
        cheap, rich, mid = spend_fee(a[0], 3_000), spend_fee(a[1], 5_000), spend_fee(a[2], 4_000)
        self.pool.add(cheap)
        self.pool.add(rich)
        self.pool.add(mid)
        self.assertEqual(set(self.pool._entries), {rich.txid, mid.txid})

    def test_pool_full_rejects_cheapest_newcomer(self):
        a = self.mine(6)
        size = len(spend_fee(a[0], 1).to_bytes())
        self.with_policy(max_pool_bytes=2 * size + 10)
        self.pool.add(spend_fee(a[0], 5_000))
        self.pool.add(spend_fee(a[1], 4_000))
        self.rejected(spend_fee(a[2], 1_000), "pool_full")
        self.assertEqual(len(self.pool), 2)

    def test_expiry(self):
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        t2 = child_of(t1, COIN)
        self.pool.add(t1)
        self.pool.add(t2)
        self.now += self.pool.policy.expiry_seconds - 1
        self.assertEqual(self.pool.expire(), [])
        self.now += 2
        self.assertEqual(len(self.pool.expire()), 2)
        self.assertEqual(len(self.pool), 0)


class WithStorageTests(MempoolTestCase):
    def test_sync_with_database_backed_chain(self):
        import os
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.chain = Blockchain(GENESIS, time_func=lambda: NOW, storage=os.path.join(tmp.name, "a.db"))
        self.addCleanup(self.chain.close)
        self.pool = Mempool(self.chain, time_func=lambda: self.now)
        a = self.mine(4)
        t1 = spend_fee(a[0], COIN)
        self.pool.add(t1)
        block = self.pool.create_block_template(ADDR2)
        mine_block(block)
        self.assertEqual(self.chain.add_block(block).status, EXTENDED)
        self.pool.sync()                                   # тела блоков подгружаются из SQLite
        self.assertEqual(len(self.pool), 0)
        self.assertEqual(self.chain.balance(ADDR2), (R - COIN) + reward(5) + COIN)


if __name__ == "__main__":
    unittest.main()
