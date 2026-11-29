"""Восстановление кошелька по сид-фразе: ввод и проверка фразы, один и тот же набор адресов, gap-сканирование по цепи."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import wallet as wallet_mod
from tests.test_blockchain import ChainTestCase, build
from tests.test_wallet import FAST_KDF, PHRASE, PW
from wallet import Wallet, WalletError, check_phrase


class PhraseCheckTests(unittest.TestCase):
    def test_normalizes_case_commas_whitespace(self):
        messy = "  " + PHRASE.upper().replace(" ", ",  ", 3) + "\n"
        self.assertEqual(check_phrase(messy), PHRASE)

    def test_wrong_word_count_is_explained(self):
        with self.assertRaisesRegex(WalletError, "Нужно 24 слова, введено 23"):
            check_phrase(" ".join(PHRASE.split()[:-1]))

    def test_typo_points_to_position(self):
        words = PHRASE.split()
        words[4] = "abandn"
        with self.assertRaisesRegex(WalletError, "5-е «abandn»"):
            check_phrase(" ".join(words))

    def test_checksum_failure_has_own_message(self):
        words = PHRASE.split()
        words[-1] = "abandon"
        with self.assertRaisesRegex(WalletError, "контрольная сумма"):
            check_phrase(" ".join(words))

    def test_ask_phrase_from_env_is_removed_from_environment(self):
        with mock.patch.dict(os.environ, {"ARCOIN_WALLET_PHRASE": PHRASE}):
            self.assertEqual(wallet_mod.ask_phrase(), PHRASE)
            self.assertNotIn("ARCOIN_WALLET_PHRASE", os.environ)


class RestoreTests(ChainTestCase):
    def setUp(self):
        super().setUp()
        FAST_KDF.start()
        self.addCleanup(FAST_KDF.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_restore_gives_same_addresses_and_survives_reload(self):
        original, phrase = Wallet.create(self.dir / "a.json", PW)
        for _ in range(4):
            original.new_address()
        restored = Wallet.restore(self.dir / "b.json", phrase, "другой-пароль-777", count=5)
        self.assertEqual(restored.addresses, original.addresses)
        reloaded = Wallet.load(self.dir / "b.json", "другой-пароль-777")
        self.assertEqual(reloaded.addresses, original.addresses)

    def test_default_restore_count_covers_a_hundred_addresses(self):
        w = Wallet.restore(self.dir / "w.json", PHRASE, PW)
        self.assertEqual(len(w.addresses), 100)

    def test_restore_refuses_to_overwrite_and_bad_phrase(self):
        Wallet.restore(self.dir / "w.json", PHRASE, PW, count=1)
        with self.assertRaises(WalletError):
            Wallet.restore(self.dir / "w.json", PHRASE, PW, count=1)
        with self.assertRaises(WalletError):
            Wallet.restore(self.dir / "x.json", "abandon " * 24, PW, count=1)
        self.assertFalse((self.dir / "x.json").exists())

    def test_scan_chain_follows_funds_chain_and_stops_at_gap(self):
        from transactions import address_of
        seed = wallet_mod._WORDS.to_seed(PHRASE)
        addr = lambda i: address_of(wallet_mod._derive_from_seed(seed, i))
        for i in (15, 34, 90):                     # 15 → достижим; 34 — в пределах 20 после 15; 90 — за разрывом
            self.chain.add_block(build(self.chain, self.chain.tip, address=addr(i)))
        w = Wallet.restore(self.dir / "w.json", PHRASE, PW, count=5)
        self.assertEqual(w.balance(self.chain), 0)           # среди первых пяти пусто
        added = w.scan_chain(self.chain, gap=20)
        self.assertEqual(len(w.addresses), 55)               # последний найденный — 34-й, за ним ещё 20 пустых
        self.assertEqual(added, 50)
        self.assertGreater(w.balance(self.chain), 0)
        self.assertNotIn(addr(90), w.addresses)               # дальний адрес за разрывом — только с большим gap
        w.scan_chain(self.chain, gap=60)
        self.assertIn(addr(90), w.addresses)
        self.assertEqual(Wallet.load(self.dir / "w.json", PW).addresses, w.addresses)   # результат сохранён в файл

    def test_scan_chain_stops_at_gap_and_needs_unlock(self):
        w = Wallet.restore(self.dir / "w.json", PHRASE, PW, count=1)
        self.assertEqual(w.scan_chain(self.chain, gap=7), 6)       # ни одной монеты: добирает до 7 пустых подряд
        self.assertEqual(len(w.addresses), 7)
        self.assertEqual(w.scan_chain(self.chain, gap=7), 0)       # повтор ничего не меняет
        with self.assertRaises(ValueError):
            w.scan_chain(self.chain, gap=0)
        w.lock()
        with self.assertRaises(WalletError):
            w.scan_chain(self.chain, gap=7)


if __name__ == "__main__":
    unittest.main()
