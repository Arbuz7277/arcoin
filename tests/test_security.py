"""v0.9.0: блокировка кошелька, баланс по статусам, усиление KDF, защита RPC, консоль."""

import asyncio
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cli
import console as console_mod
import params
import wallet as wallet_mod
from blockchain import Blockchain
from mempool import Mempool
from rpc import AUTH_BAN, MAX_AUTH_FAILS, RpcServer, make_cookie
from tests.netutil import NetTestCase
from tests.test_blockchain import GENESIS, NOW, ChainTestCase, build
from tests.test_rpc import TOKEN, http, rpc_call
from transactions import InsufficientFunds
from wallet import Wallet, WalletError, WalletLocked

PW = "пароль-12345"
FAST = mock.patch.object(wallet_mod, "KDF_N", 2**10)


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class WalletLockTests(unittest.TestCase):
    def setUp(self):
        FAST.start()
        self.addCleanup(FAST.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "wallet.json"
        self.w, self.phrase = Wallet.create(self.path, PW)
        self.clock = FakeClock()
        self.w._clock = self.clock

    def test_lock_wipes_secrets_but_keeps_addresses(self):
        addrs = self.w.addresses
        self.w.lock()
        self.assertTrue(self.w.is_locked)
        self.assertEqual(self.w.addresses, addrs)
        self.assertIsNone(self.w._mnemonic)
        self.assertIsNone(self.w._seed)
        self.assertIsNone(self.w._file_key)
        self.assertEqual(self.w._keys, {})
        for op in (self.w.new_address, self.w.export_mnemonic, self.w.save):
            with self.assertRaises(WalletLocked):
                op()

    def test_password_not_kept_in_memory(self):
        self.assertFalse(any(v == PW for v in vars(self.w).values()))

    def test_unlock_and_autolock(self):
        self.w.lock()
        with self.assertRaises(WalletError):
            self.w.unlock("не-тот-пароль-1")
        self.assertTrue(self.w.is_locked)
        self.w.unlock(PW, 60)
        self.assertFalse(self.w.is_locked)
        self.assertEqual(self.w.export_mnemonic(), self.phrase)
        self.clock.t += 59
        self.assertFalse(self.w.is_locked)
        self.clock.t += 2
        self.assertTrue(self.w.is_locked)          # срок вышел: ключи стёрты
        self.assertIsNone(self.w._seed)

    def test_new_address_after_unlock_persists_and_matches(self):
        self.w.lock()
        self.w.unlock(PW, 60)
        second = self.w.new_address()
        self.assertEqual(Wallet.load(self.path, PW).addresses, [self.w.addresses[0], second])

    def test_bad_timeout(self):
        for bad in (0, -5, 10**9, True, "5"):
            with self.assertRaises(ValueError):
                self.w.unlock(PW, bad)

    def test_bruteforce_lockout_grows(self):
        self.w.lock()
        for _ in range(wallet_mod.MAX_FAILED_UNLOCKS):
            with self.assertRaises(WalletError):
                self.w.unlock("неверный-пароль-1")
        with self.assertRaisesRegex(WalletError, "подождите"):
            self.w.unlock(PW)                      # даже верный пароль не принимается во время паузы
        self.clock.t += wallet_mod.LOCKOUT_SECONDS + 1
        for _ in range(wallet_mod.MAX_FAILED_UNLOCKS):
            with self.assertRaises(WalletError):
                self.w.unlock("неверный-пароль-1")
        self.clock.t += wallet_mod.LOCKOUT_SECONDS + 1
        with self.assertRaisesRegex(WalletError, "подождите"):   # вторая пауза вдвое длиннее
            self.w.unlock(PW)
        self.clock.t += wallet_mod.LOCKOUT_SECONDS * 2
        self.w.unlock(PW)
        self.assertFalse(self.w.is_locked)

    def test_set_unlock_timeout(self):
        self.w.set_unlock_timeout(10)
        self.clock.t += 11
        self.assertTrue(self.w.is_locked)


class PasswordAndKdfTests(unittest.TestCase):
    def setUp(self):
        FAST.start()
        self.addCleanup(FAST.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "wallet.json"

    def test_weak_passwords_rejected(self):
        self.assertEqual(wallet_mod.MIN_PASSWORD, 12)
        for bad in ("a" * 40, "abababababab", "11111111111", "короткий"):
            with self.assertRaises(WalletError, msg=bad):
                wallet_mod.check_password(bad)
        wallet_mod.check_password("abcdef-123456")

    def test_default_kdf_is_strong(self):
        FAST.stop()                                    # на время проверки снимаем тестовый патч
        try:
            self.assertEqual(wallet_mod.KDF_N, 2**17)
        finally:
            FAST.start()

    def test_hostile_kdf_parameters_rejected(self):
        Wallet.create(self.path, PW)
        good = json.loads(self.path.read_text())
        for n in (2**40, 0, 3, 1000, -1, "1024", True, 2**9):
            self.path.write_text(json.dumps({**good, "n": n}))
            with self.assertRaises(WalletError, msg=n):
                Wallet.load(self.path, PW)

    def test_weak_file_is_upgraded_on_load(self):
        w, phrase = Wallet.create(self.path, PW)       # создан с N=2**10 (патч)
        self.assertEqual(json.loads(self.path.read_text())["n"], 2**10)
        with mock.patch.object(wallet_mod, "KDF_N", 2**12):
            w2 = Wallet.load(self.path, PW)
            self.assertEqual(json.loads(self.path.read_text())["n"], 2**12)
            self.assertEqual(w2.export_mnemonic(), phrase)
            w2.lock()
            w2.unlock(PW, 30)                          # и после апгрейда открывается
        self.assertEqual(Wallet.load(self.path, PW).addresses, w.addresses)

    @unittest.skipUnless(os.name == "posix", "права posix")
    def test_load_fixes_loose_permissions(self):
        Wallet.create(self.path, PW)
        os.chmod(self.path, 0o644)
        Wallet.load(self.path, PW)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_env_password_is_removed_from_environment(self):
        with mock.patch.dict(os.environ, {"ARCOIN_WALLET_PASSWORD": PW}):
            self.assertEqual(wallet_mod.ask_password(), PW)
            self.assertNotIn("ARCOIN_WALLET_PASSWORD", os.environ)


class BalancesTests(ChainTestCase):
    def setUp(self):
        super().setUp()
        FAST.start()
        self.addCleanup(FAST.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.w, _ = Wallet.create(Path(tmp.name) / "w.json", PW)
        self.addr = self.w.addresses[0]

    def fund(self, n):
        for _ in range(n):
            self.chain.add_block(build(self.chain, self.chain.tip, address=self.addr))

    def reward(self):
        return build(self.chain, self.chain.tip).coinbase.outputs[0].amount

    def test_empty(self):
        b = self.w.balances(self.chain)
        self.assertEqual((b["confirmed"], b["immature"], b["total"], b["spendable"]), (0, 0, 0, 0))

    def test_immature_vs_confirmed_follows_maturity(self):
        r = self.reward()
        self.fund(2)                                   # зрелость в тестах 3: следующий блок — высота 3
        b = self.w.balances(self.chain)
        self.assertEqual((b["confirmed"], b["immature"]), (0, 2 * r))
        self.assertEqual([o["blocks_left"] for o in b["immature_outputs"]], [1, 2])
        self.fund(1)
        b = self.w.balances(self.chain)
        self.assertEqual((b["confirmed"], b["immature"], b["total"]), (r, 2 * r, 3 * r))
        self.assertEqual(b["spendable"], r)
        self.assertEqual(self.w.balance(self.chain), 3 * r)           # старый метод: всё в цепи
        self.assertEqual(b["maturity"], params.COINBASE_MATURITY)

    def test_matches_spendable(self):
        self.fund(6)
        b = self.w.balances(self.chain)
        self.assertEqual(b["spendable"], sum(o.amount for _, o in self.w.spendable(self.chain)))

    def test_mempool_pending_in_and_out(self):
        self.fund(5)
        r = self.reward()
        pool = Mempool(self.chain)
        other = Wallet.create(Path(self.w.path).with_name("o.json"), PW)[0]
        self.w.create_transfer(self.chain, other.addresses[0], 1000)
        tx = self.w.create_transfer(self.chain, other.addresses[0], 1000, mempool=pool)
        entry = pool.add(tx)
        b = self.w.balances(self.chain, pool)
        spent = sum(self.chain.utxo.get(i.outpoint).amount for i in tx.inputs)
        change = spent - 1000 - entry.fee
        self.assertEqual(b["pending_out"], spent)
        self.assertEqual(b["pending_in"], change)
        self.assertEqual(b["spendable"], b["confirmed"] - spent)
        self.assertEqual(b["total"], b["confirmed"] - spent + b["immature"] + change)
        ob = other.balances(self.chain, pool)                    # получатель видит входящее как «в ожидании»
        self.assertEqual((ob["pending_in"], ob["confirmed"]), (1000, 0))


class FeeGuardTests(ChainTestCase):
    def setUp(self):
        super().setUp()
        FAST.start()
        self.addCleanup(FAST.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.w, _ = Wallet.create(Path(tmp.name) / "w.json", PW)
        for _ in range(5):
            self.chain.add_block(build(self.chain, self.chain.tip, address=self.w.addresses[0]))

    def test_fee_larger_than_amount_requires_flag(self):
        a = self.w.addresses[0]
        with self.assertRaisesRegex(ValueError, "Комиссия"):
            self.w.create_transfer(self.chain, a, 1000, fee=5000)
        tx = self.w.create_transfer(self.chain, a, 1000, fee=5000, allow_high_fee=True)
        self.assertTrue(all(i.is_signed for i in tx.inputs))
        self.w.create_transfer(self.chain, a, 1000, fee=1000)       # ровно равно сумме — допустимо

    def test_locked_wallet_cannot_sign(self):
        self.w.lock()
        with self.assertRaises(WalletLocked):
            self.w.create_transfer(self.chain, self.w.addresses[0], 1000)

    def test_bad_fee_type(self):
        for bad in (1.5, "5", True):
            with self.assertRaises(ValueError):
                self.w.create_transfer(self.chain, self.w.addresses[0], 1000, fee=bad)


class RpcSecurityBase(NetTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        FAST.start()
        self.addCleanup(FAST.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.wallet, _ = Wallet.create(self.tmp / "wallet.json", PW)
        self.addr = self.wallet.addresses[0]
        chain = Blockchain(GENESIS, time_func=lambda: NOW)
        for _ in range(5):
            chain.add_block(build(chain, chain.tip, address=self.addr))
        self.node = await self.make_node(chain=chain)
        self.clock = FakeClock()
        self.wallet._clock = self.clock
        self.wallet.lock()
        self.server = RpcServer(self.node, self.wallet, TOKEN, port=0, clock=self.clock)
        await self.server.start()

    async def asyncTearDown(self):
        await self.server.stop()
        await super().asyncTearDown()

    async def ask(self, method, *params_):
        status, reply = await http(self.server.port, rpc_call(method, *params_))
        self.assertEqual(status, 200)
        return reply


class RpcSecurityTests(RpcSecurityBase):
    async def test_wallet_locked_by_default(self):
        self.assertTrue((await self.ask("walletstatus"))["result"]["locked"])
        for method, args in (("getnewaddress", ()), ("sendtoaddress", (self.addr, 1000)), ("previewsend", (self.addr, 1000))):
            self.assertIn("заблокирован", (await self.ask(method, *args))["error"]["message"], method)
        self.assertEqual((await self.ask("listaddresses"))["result"], [self.addr])   # публичное доступно
        self.assertGreater((await self.ask("getbalance"))["result"], 0)

    async def test_unlock_send_lock(self):
        self.assertTrue((await self.ask("walletpassphrase", PW, 60))["result"])
        st = (await self.ask("walletstatus"))["result"]
        self.assertFalse(st["locked"])
        self.assertLessEqual(st["unlock_seconds_left"], 60)
        other = Wallet.create(self.tmp / "o.json", PW)[0].addresses[0]
        pv = (await self.ask("previewsend", other, 50_000))["result"]
        self.assertEqual(pv["amount"], 50_000)
        self.assertGreater(pv["fee"], 0)
        self.assertEqual((await self.ask("getmempoolinfo"))["result"]["size"], 0)   # предпросмотр ничего не отправляет
        txid = (await self.ask("sendtoaddress", other, 50_000, pv["fee"]))["result"]
        self.assertEqual((await self.ask("getrawmempool"))["result"], [txid])
        self.assertTrue((await self.ask("walletlock"))["result"])
        self.assertIn("заблокирован", (await self.ask("sendtoaddress", other, 1000))["error"]["message"])

    async def test_wrong_password_and_bad_params(self):
        self.assertIn("Неверный пароль", (await self.ask("walletpassphrase", "не-тот-пароль-1", 60))["error"]["message"])
        self.assertIn("error", await self.ask("walletpassphrase", 12345, 60))
        self.assertIn("error", await self.ask("walletpassphrase", PW, 10**9))
        self.assertIn("error", await self.ask("walletpassphrase", PW, "60"))
        self.assertTrue((await self.ask("walletstatus"))["result"]["locked"])

    async def test_autolock_task(self):
        await self.ask("walletpassphrase", PW, 5)
        self.clock.t += 6
        for _ in range(30):
            await asyncio.sleep(0.1)
            if self.wallet._seed is None:
                break
        self.assertIsNone(self.wallet._seed)       # фоновая задача сама стёрла ключи

    async def test_send_high_fee_guard_over_rpc(self):
        await self.ask("walletpassphrase", PW, 60)
        reply = await self.ask("sendtoaddress", self.addr, 1000, 5000)
        self.assertIn("Комиссия", reply["error"]["message"])
        self.assertIn("result", await self.ask("sendtoaddress", self.addr, 1000, 5000, True))

    async def test_getbalances(self):
        b = (await self.ask("getbalances"))["result"]
        self.assertEqual(b["height"], 5)
        self.assertEqual(b["total"], b["confirmed"] + b["immature"])
        self.assertEqual((len(b["immature_outputs"]), b["maturity"]), (2, params.COINBASE_MATURITY))
        self.assertGreater(b["confirmed"], 0)

    async def test_stop_locks_wallet_and_removes_cookie(self):
        cookie = self.tmp / "rpc.cookie"
        make_cookie(cookie)
        self.server.cookie_path = cookie
        await self.ask("walletpassphrase", PW, 60)
        await self.server.stop()
        self.assertTrue(self.wallet.is_locked)
        self.assertFalse(cookie.exists())

    async def test_no_unlock_over_non_loopback(self):
        self.server.host = "0.0.0.0"        # имитация внешнего RPC
        self.assertIn("loopback", (await self.ask("walletpassphrase", PW, 60))["error"]["message"])
        self.server.host = "127.0.0.1"


class RpcHttpHardeningTests(RpcSecurityBase):
    async def test_host_header_checked(self):
        async def raw(host):
            body = json.dumps(rpc_call("getblockcount")).encode()
            r, w = await asyncio.open_connection("127.0.0.1", self.server.port)
            w.write((f"POST / HTTP/1.1\r\n{'Host: ' + host + chr(13) + chr(10) if host else ''}"
                     f"Content-Length: {len(body)}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n").encode() + body)
            data = await asyncio.wait_for(r.read(), 5)
            w.close()
            return int(data.split(b" ", 2)[1])
        self.assertEqual(await raw("127.0.0.1:28332"), 200)
        self.assertEqual(await raw("localhost"), 200)
        self.assertEqual(await raw("[::1]:28332"), 200)
        self.assertEqual(await raw("evil.example.com"), 403)      # DNS-rebinding
        self.assertEqual(await raw("evil.example.com:28332"), 403)
        self.assertEqual(await raw(""), 403)

    async def test_auth_failures_ban_ip(self):
        for _ in range(MAX_AUTH_FAILS):
            self.assertEqual((await http(self.server.port, rpc_call("getblockcount"), token="неверный"))[0], 401)
        self.assertEqual((await http(self.server.port, rpc_call("getblockcount")))[0], 429)   # даже верный токен
        self.clock.t += AUTH_BAN + 1
        self.assertEqual((await http(self.server.port, rpc_call("getblockcount")))[0], 200)

    async def test_failures_expire_outside_window(self):
        for _ in range(MAX_AUTH_FAILS - 1):
            await http(self.server.port, rpc_call("getblockcount"), token="неверный")
            self.clock.t += 20
        self.assertEqual((await http(self.server.port, rpc_call("getblockcount")))[0], 200)

    async def test_password_not_echoed_in_errors(self):
        status, reply = await http(self.server.port, {"jsonrpc": "2.0", "id": 1, "method": "walletpassphrase",
                                                       "params": ["секрет-пароль-777", 60, "лишний"]})
        self.assertNotIn("секрет-пароль-777", json.dumps(reply, ensure_ascii=False))


class CookieTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "права posix")
    def test_cookie_permissions_reset_even_if_file_existed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rpc.cookie"
            path.write_text("старый")
            os.chmod(path, 0o666)
            token = make_cookie(path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_text(), token)
            self.assertEqual(len(token), 64)


class FormatTests(unittest.TestCase):
    def test_short_format(self):
        self.assertEqual(cli.format_arc_short(0), "0 ARC")
        self.assertEqual(cli.format_arc_short(8_589_934_592), "8.589934592 ARC")
        self.assertEqual(cli.format_arc_short(1_500_000_000), "1.5 ARC")
        self.assertEqual(cli.format_arc_short(1_234_567 * 10**9 + 1), "1 234 567.000000001 ARC")
        self.assertEqual(cli.format_arc_short(-10**9), "-1 ARC")

    def test_eta(self):
        self.assertEqual(cli.format_eta(0), "~0 мин")
        self.assertEqual(cli.format_eta(30), "~1 ч 00 мин")        # 30 блоков по 120 с
        self.assertEqual(cli.format_eta(100), "~3 ч 20 мин")

    def test_balances_table(self):
        b = {"confirmed": 10**9, "spendable": 10**9, "immature": 2 * 10**9, "pending_in": 0, "pending_out": 0,
             "total": 3 * 10**9, "maturity": 100, "height": 7,
             "immature_outputs": [{"amount": 10**9, "address": "a", "height": 5, "confirmations": 3, "blocks_left": 97}] * 7}
        text = cli.format_balances(b)
        self.assertIn("блок 7", text)
        self.assertIn("Подтверждено", text)
        self.assertIn("Не подтверждено", text)
        self.assertIn("3/100", text)
        self.assertIn("осталось 97", text)
        self.assertIn("ещё 2", text)


class ConsoleTests(RpcSecurityBase):
    """Консоль — блокирующий urllib: гоняем её в потоке, пока сервер крутится в цикле событий."""

    def make(self, inputs, passwords=(PW,)):
        out = io.StringIO()
        inputs, passwords = iter(inputs), iter(passwords)
        c = console_mod.Console(f"http://127.0.0.1:{self.server.port}/", TOKEN, self.tmp,
                                input_fn=lambda prompt="": next(inputs), password_fn=lambda prompt="": next(passwords),
                                out=out, color=False)
        return c, out

    async def run_console(self, inputs, passwords=(PW,)):
        c, out = self.make(inputs, passwords)
        code = await asyncio.to_thread(c.run)
        return code, out.getvalue()

    async def test_balance_and_status(self):
        code, text = await self.run_console(["balance", "quit"])
        self.assertEqual(code, 0)
        self.assertIn("заблокирован", text)
        self.assertIn("Доступно сейчас", text)
        self.assertIn("Не подтверждено", text)
        self.assertIn("осталось", text)

    async def test_send_requires_confirmation_and_relocks(self):
        other = Wallet.create(self.tmp / "o.json", PW)[0].addresses[0]
        code, text = await self.run_console([f"send {other} 0.00005", "", "", "quit"])   # Enter на подтверждении = отмена
        self.assertIn("отменено", text)
        self.assertEqual(self.node.mempool.entries(), [])
        self.assertTrue(self.wallet.is_locked)                       # разблокировали на операцию — и заблокировали обратно
        code, text = await self.run_console([f"send {other} 0.00005", "", other[-4:], "quit"])
        self.assertIn("отправлено", text)
        self.assertEqual(len(self.node.mempool.entries()), 1)
        self.assertTrue(self.wallet.is_locked)

    async def test_wrong_confirmation_cancels(self):
        other = Wallet.create(self.tmp / "o.json", PW)[0].addresses[0]
        _, text = await self.run_console([f"send {other} 0.00005", "", "xxxx", "quit"])
        self.assertIn("отправка отменена", text)
        self.assertEqual(self.node.mempool.entries(), [])

    async def test_bad_input_and_wrong_password(self):
        _, text = await self.run_console(["send плохой-адрес 1", "", "foo", "quit"],
                                         passwords=("не-тот-пароль-1",))
        self.assertIn("ошибка", text)
        self.assertIn("неизвестная команда", text)
        self.assertTrue(self.wallet.is_locked)

    async def test_new_address_and_seed(self):
        _, text = await self.run_console(["new", "addresses", "quit"])
        self.assertEqual(len(self.wallet.addresses), 2)
        self.assertTrue(self.wallet.is_locked)
        phrase = Wallet.load(self.tmp / "wallet.json", PW).export_mnemonic()
        _, text = await self.run_console(["seed", "", "quit"])
        self.assertIn(phrase, text)
        _, text = await self.run_console(["seed", "quit"], passwords=("не-тот-пароль-1",))
        self.assertNotIn(phrase, text)

    async def test_unreachable_node(self):
        c = console_mod.Console("http://127.0.0.1:1/", TOKEN, self.tmp, input_fn=lambda p="": "quit", out=io.StringIO(), color=False)
        self.assertEqual(await asyncio.to_thread(c.run), 2)


if __name__ == "__main__":
    unittest.main()
