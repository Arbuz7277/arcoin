import os
import tempfile
import unittest
from unittest import mock

import consensus
import params
import storage
from amount import COIN
from block import InvalidBlock
from blockchain import EXTENDED, REORG, SIDE_BRANCH, Blockchain
from storage import BlockStore, StorageError
from tests.helpers import ADDR, ADDR2
from tests.test_blockchain import GENESIS, NOW, R, STEP, build, reward, spend
from transactions import OutPoint


class StorageTestCase(unittest.TestCase):
    def setUp(self):
        for p in (
            mock.patch.object(consensus, "POW_LIMIT", 2**252),
            mock.patch.object(params, "COINBASE_MATURITY", 3),
            mock.patch.object(params, "RETARGET_INTERVAL", 6),
        ):
            p.start()
            self.addCleanup(p.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "arcoin.db")
        self.open()

    def open(self, genesis=GENESIS):
        chain = Blockchain(genesis, time_func=lambda: NOW, storage=self.path)
        self.chain = chain
        self.addCleanup(chain.close)
        return chain

    def reopen(self):
        self.chain.close()
        return self.open()

    def node(self, block):
        return self.chain.get_node(block.hash)

    def extend(self, n, address=ADDR):
        blocks = []
        for _ in range(n):
            b = build(self.chain, self.chain.tip, address=address)
            self.assertEqual(self.chain.add_block(b).status, EXTENDED)
            blocks.append(b)
        return blocks

    def utxo_state(self):
        return {(p.txid, p.index): (o.amount, o.address) for p, o in self.chain.utxo}

    def db_utxo_state(self):
        store = BlockStore(self.path)
        try:
            return {(p.txid, p.index): (o.amount, o.address) for p, o in store.load_utxo()}
        finally:
            store.close()


class PersistenceTests(StorageTestCase):
    def test_fresh_database_holds_genesis(self):
        self.assertEqual(self.chain.height, 0)
        again = self.reopen()
        self.assertEqual((again.height, again.tip_hash), (0, GENESIS.hash))
        self.assertEqual(len(again.utxo), 0)

    def test_state_survives_reopen(self):
        blocks = self.extend(5)
        tx = spend(blocks[0])
        b6 = build(self.chain, self.chain.tip, [tx], amount=reward(6) + COIN)
        self.assertEqual(self.chain.add_block(b6).status, EXTENDED)
        before = (self.chain.tip_hash, self.chain.height, self.chain.chain_work, self.utxo_state())
        again = self.reopen()
        self.assertEqual((again.tip_hash, again.height, again.chain_work, self.utxo_state()), before)
        self.assertEqual(again.balance(ADDR2), R - COIN)
        self.assertEqual(again.get_block(b6.hash).hash, b6.hash)
        self.assertEqual(again.get_block_by_height(3).hash, blocks[2].hash)
        self.assertTrue(again.is_in_active_chain(blocks[4].hash))

    def test_database_matches_memory(self):
        self.extend(4)
        self.chain.add_block(build(self.chain, self.chain.tip, [spend(self.chain.get_block_by_height(1))],
                                   amount=reward(5) + COIN))
        self.assertEqual(self.db_utxo_state(), self.utxo_state())
        store = BlockStore(self.path)
        self.addCleanup(store.close)
        self.assertEqual(store.address_balance(ADDR), self.chain.balance(ADDR))
        self.assertEqual(store.address_balance(ADDR2), self.chain.balance(ADDR2))
        self.assertEqual(store.utxo_total(), self.chain.utxo.total_supply())

    def test_block_bodies_not_kept_in_memory(self):
        (b,) = self.extend(1)
        self.assertIsNone(self.node(b)._block)
        self.assertEqual(self.node(b).block.hash, b.hash)

    def test_maturity_enforced_after_reopen(self):
        a = self.extend(2)
        self.reopen()
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(build(self.chain, self.chain.tip, [spend(a[0])]))   # возраст 2 < 3
        self.chain.add_block(build(self.chain, self.chain.tip))
        ok = build(self.chain, self.chain.tip, [spend(a[0])], amount=reward(4) + COIN)
        self.assertEqual(self.chain.add_block(ok).status, EXTENDED)

    def test_foreign_genesis_rejected(self):
        self.extend(1)
        self.chain.close()
        from block import Block, BlockHeader, make_coinbase
        from merkle import merkle_root
        from miner import mine_block
        cb = make_coinbase(ADDR, 1, 0, message=b"other", timestamp=1)
        other = Block(BlockHeader(bytes(32), merkle_root([cb.txid]), 1, consensus.target_to_bits(2**252)), [cb])
        mine_block(other)
        with self.assertRaises(StorageError):
            Blockchain(other, storage=self.path)

    def test_newer_schema_rejected(self):
        self.chain.close()
        import sqlite3
        db = sqlite3.connect(self.path)
        db.execute(f"PRAGMA user_version={storage.SCHEMA_VERSION + 1}")
        db.close()
        with self.assertRaises(StorageError):
            BlockStore(self.path)

    def test_orphans_are_not_persisted(self):
        b1 = build(self.chain, self.chain.tip)
        from tests.test_blockchain import blockchain as bc
        stub = bc.BlockNode(b1.hash, b1, self.chain.tip, 1, 0, 0)
        self.chain.add_block(build(self.chain, stub, height=2))
        self.assertEqual(self.chain.orphan_count, 1)
        self.assertEqual(self.reopen().orphan_count, 0)


class ReorgPersistenceTests(StorageTestCase):
    def fork(self):
        a = self.extend(2)
        g = self.chain.get_node(GENESIS.hash)
        b = []
        parent = g
        for _ in range(3):
            blk = build(self.chain, parent, address=ADDR2)
            self.chain.add_block(blk)
            parent = self.node(blk)
            b.append(blk)
        return a, b

    def test_reorg_persisted(self):
        a, b = self.fork()
        self.assertEqual(self.chain.tip_hash, b[2].hash)
        self.assertEqual(self.db_utxo_state(), self.utxo_state())
        again = self.reopen()
        self.assertEqual(again.tip_hash, b[2].hash)
        self.assertEqual(again.balance(ADDR2), 3 * R)
        self.assertEqual(again.balance(ADDR), 0)
        self.assertFalse(again.is_in_active_chain(a[0].hash))
        self.assertIn(a[1].hash, again)                     # боковая ветка известна

    def test_reorg_back_after_reopen_uses_stored_undo(self):
        a, b = self.fork()
        self.reopen()
        a3 = build(self.chain, self.node(a[1]), address=ADDR)
        self.assertEqual(self.chain.add_block(a3).status, SIDE_BRANCH)
        a4 = build(self.chain, self.node(a3), address=ADDR)
        r = self.chain.add_block(a4)                         # откат b (undo берётся из SQLite)
        self.assertEqual(r.status, REORG)
        self.assertEqual(r.reorg.disconnected, [b[2].hash, b[1].hash, b[0].hash])
        self.assertEqual(self.chain.balance(ADDR), 4 * R)
        self.assertEqual(self.chain.balance(ADDR2), 0)
        self.assertEqual(self.db_utxo_state(), self.utxo_state())
        self.assertEqual(self.reopen().tip_hash, a4.hash)

    def test_reorg_restores_spent_outputs_in_database(self):
        a = self.extend(4)
        a5 = build(self.chain, self.chain.tip, [spend(a[0])], amount=reward(5) + COIN)
        self.chain.add_block(a5)
        self.reopen()
        parent = self.node(a[2])
        for _ in range(3):
            blk = build(self.chain, parent, address=ADDR2)
            self.chain.add_block(blk)
            parent = self.node(blk)
        self.assertIn(OutPoint(a[0].txs[0].txid, 0), self.chain.utxo)
        self.assertEqual(self.db_utxo_state(), self.utxo_state())
        self.assertEqual(self.reopen().balance(ADDR), 3 * R)

    def test_invalid_mark_persisted(self):
        a = self.extend(3)
        before = (self.chain.tip_hash, self.utxo_state())
        bad = build(self.chain, self.chain.tip, amount=reward(4) + 1)
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(bad)
        self.reopen()
        self.assertEqual((self.chain.tip_hash, self.utxo_state()), before)
        with self.assertRaises(InvalidBlock):                # плохой блок помнят и после перезапуска
            self.chain.add_block(bad)
        with self.assertRaises(InvalidBlock):
            self.chain.add_block(build(self.chain, self.node(bad), height=5))
        self.assertEqual(self.chain.add_block(build(self.chain, self.chain.tip)).status, EXTENDED)


class AtomicityTests(StorageTestCase):
    def test_failed_write_leaves_database_untouched(self):
        self.extend(2)
        before = (self.chain.tip_hash, self.db_utxo_state())
        block = build(self.chain, self.chain.tip)
        with mock.patch.object(BlockStore, "apply_connect", side_effect=RuntimeError("диск")):
            with self.assertRaises(RuntimeError):
                self.chain.add_block(block)
        with self.assertRaises(StorageError):                # цепь в памяти рассогласована — работать нельзя
            self.chain.add_block(block)
        again = self.reopen()
        self.assertEqual((again.tip_hash, self.db_utxo_state()), before)
        self.assertEqual(again.height, 2)
        self.assertNotIn(block.hash, again)                  # блок не записан вовсе
        self.assertEqual(again.add_block(block).status, EXTENDED)

    def test_undo_roundtrip(self):
        a = self.extend(3)
        b4 = build(self.chain, self.chain.tip, [spend(a[0])], amount=reward(4) + COIN)
        self.chain.add_block(b4)
        store = BlockStore(self.path)
        self.addCleanup(store.close)
        block = self.chain.get_block(b4.hash)
        undos = storage.decode_undo(store.load_undo(b4.hash), block)
        self.assertEqual(len(undos), 2)                      # обычная транзакция + coinbase
        self.assertEqual([o.amount for _, o in undos[0].spent], [R])
        self.assertEqual(undos[1].spent, [])
        self.assertEqual(storage.encode_undo(undos), store.load_undo(b4.hash))


if __name__ == "__main__":
    unittest.main()
