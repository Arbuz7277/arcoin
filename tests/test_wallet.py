import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wallet as wallet_mod
from mempool import Mempool
from tests.test_blockchain import ChainTestCase, build
from transactions import InsufficientFunds, address_of
from wallet import Wallet, WalletError

FAST_KDF = mock.patch.object(wallet_mod, "KDF_N", 2**10)  # scrypt полегче — в тестах не нужна стойкость


PW = "пароль-12345"
PHRASE = ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
          "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art")


class Slip10Tests(unittest.TestCase):
    def test_official_vector_1(self):
        """Тестовый вектор 1 из SLIP-0010 (ed25519)."""
        key, chain = wallet_mod.slip10_master(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
        self.assertEqual(key.hex(), "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7")
        self.assertEqual(chain.hex(), "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb")
        key, chain = wallet_mod.slip10_child(key, chain, 0)
        self.assertEqual(key.hex(), "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3")
        self.assertEqual(chain.hex(), "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69")

    def test_derivation_is_deterministic_and_distinct(self):
        a = [wallet_mod.derive_key(PHRASE, i) for i in range(3)]
        self.assertEqual([address_of(k) for k in a], [address_of(wallet_mod.derive_key(PHRASE, i)) for i in range(3)])
        self.assertEqual(len({address_of(k) for k in a}), 3)


class WalletFileTests(unittest.TestCase):
    def setUp(self):
        FAST_KDF.start()
        self.addCleanup(FAST_KDF.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "wallet.json"

    def test_create_returns_valid_24_word_phrase(self):
        w, phrase = Wallet.create(self.path, PW)
        self.assertEqual(len(phrase.split()), 24)
        self.assertEqual(w.export_mnemonic(), phrase)
        self.assertEqual(w.addresses, [address_of(wallet_mod.derive_key(phrase, 0))])
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_file_never_contains_phrase_or_keys(self):
        _, phrase = Wallet.create(self.path, PW)
        raw = self.path.read_text()
        self.assertFalse(any(word in json.loads(raw) for word in ("mnemonic", "keys")))
        self.assertNotIn(phrase.split()[0] + " " + phrase.split()[1], raw)

    def test_password_is_mandatory(self):
        for bad in (None, "", "коротко"):
            with self.assertRaises(WalletError):
                Wallet.create(self.path, bad)
        self.assertFalse(self.path.exists())
        Wallet.create(self.path, PW)
        for bad in (None, "", "не-тот-пароль"):
            with self.assertRaises(WalletError):
                Wallet.load(self.path, bad)

    def test_roundtrip_and_new_address_persist(self):
        w, _ = Wallet.create(self.path, PW)
        second = w.new_address()
        w2 = Wallet.load(self.path, PW)
        self.assertEqual(w2.addresses, w.addresses)
        self.assertEqual(w2.addresses[1], second)
        self.assertEqual(len(Wallet.load(self.path, PW).addresses), 2)

    def test_restore_gives_same_addresses(self):
        w, phrase = Wallet.create(self.path, PW)
        for _ in range(4):
            w.new_address()
        other = self.path.with_name("restored.json")
        r = Wallet.restore(other, phrase.upper().replace(" ", "  "), "другой-пароль-1", count=5)  # регистр и пробелы не важны
        self.assertEqual(r.addresses, w.addresses)
        self.assertEqual(Wallet.load(other, "другой-пароль-1").addresses, w.addresses)

    def test_restore_rejects_bad_phrase_and_existing_file(self):
        for bad in ("раз два три", PHRASE.replace("art", "abandon"), PHRASE + " abandon", ""):
            with self.assertRaises(WalletError):
                Wallet.restore(self.path.with_name("x.json"), bad, PW)
        Wallet.create(self.path, PW)
        with self.assertRaises(WalletError):
            Wallet.restore(self.path, PHRASE, PW)
        with self.assertRaises(WalletError):
            Wallet.create(self.path, PW)

    def test_corrupted_files(self):
        Wallet.create(self.path, PW)
        good = json.loads(self.path.read_text())
        for bad in ("не json", "{}", json.dumps({**good, "version": 1}),
                    json.dumps({**good, "data": good["data"][:-2] + "00"})):
            self.path.write_text(bad)
            with self.assertRaises(WalletError):
                Wallet.load(self.path, PW)


class WalletSpendTests(ChainTestCase):
    def setUp(self):
        super().setUp()
        FAST_KDF.start()
        self.addCleanup(FAST_KDF.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.w, _ = Wallet.create(Path(tmp.name) / "w.json", PW)
        self.addr = self.w.addresses[0]

    def fund(self, n, address=None):
        for _ in range(n):
            self.chain.add_block(build(self.chain, self.chain.tip, address=address or self.addr))

    def test_immature_not_spendable(self):
        self.fund(2)  # зрелость в тестах = 3
        self.assertGreater(self.w.balance(self.chain), 0)
        with self.assertRaises(InsufficientFunds):
            self.w.create_transfer(self.chain, self.addr, 1000)

    def test_transfer_accepted_with_auto_fee(self):
        self.fund(5)
        pool = Mempool(self.chain)
        other = Wallet.create(Path(self.w.path).with_name("o.json"), PW)[0].addresses[0]
        tx = self.w.create_transfer(self.chain, other, 12345, mempool=pool)
        entry = pool.add(tx)
        self.assertGreaterEqual(entry.fee, len(tx.to_bytes()))
        self.assertEqual(sum(o.amount for o in tx.outputs) + entry.fee, sum(self.chain.utxo.get(i.outpoint).amount for i in tx.inputs))

    def test_pool_spent_outputs_excluded(self):
        self.fund(3)  # при зрелости 3 к блоку 4 зрел ровно один выход
        pool = Mempool(self.chain)
        pool.add(self.w.create_transfer(self.chain, self.addr, 5000, mempool=pool))
        self.assertEqual(self.w.spendable(self.chain, pool), [])
        with self.assertRaises(InsufficientFunds):
            self.w.create_transfer(self.chain, self.addr, 5000, mempool=pool)

    def test_several_keys_in_one_transaction(self):
        second = self.w.new_address()
        self.fund(1)
        self.fund(1, second)
        self.fund(3)  # зрелы выходы блоков 1–3: два первого адреса и один второго
        pool = Mempool(self.chain)
        spendable = sum(o.amount for _, o in self.w.spendable(self.chain))
        tx = self.w.create_transfer(self.chain, self.addr, spendable - 100_000, mempool=pool)
        self.assertEqual(len(tx.inputs), 3)
        self.assertEqual(len({i.public_key for i in tx.inputs}), 2)
        pool.add(tx)  # подписи обоих ключей прошли проверку

    def test_bad_arguments(self):
        self.fund(5)
        for amount in (0, -1, True, 1.5, "10"):
            with self.assertRaises(ValueError):
                self.w.create_transfer(self.chain, self.addr, amount)
        with self.assertRaises(ValueError):
            self.w.create_transfer(self.chain, "не-адрес", 1000)
        with self.assertRaises(ValueError):
            self.w.create_transfer(self.chain, self.addr, 1000, fee=-1)
        with self.assertRaises(InsufficientFunds):
            self.w.create_transfer(self.chain, self.addr, 10**30)


if __name__ == "__main__":
    unittest.main()
