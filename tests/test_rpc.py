import asyncio
import json
import tempfile
from pathlib import Path
from unittest import mock

import wallet as wallet_mod
from blockchain import Blockchain
from cli import format_arc, parse_arc
from mempool import Mempool
from node import Node, NodeConfig
from rpc import MAX_BODY, RpcServer
from tests.netutil import NetTestCase, until
from tests.test_blockchain import GENESIS, NOW, build
from wallet import Wallet

TOKEN = "t" * 64


async def http(port, payload=None, *, token=TOKEN, raw=None, method="POST", length=None):
    """Минимальный HTTP-клиент: возвращает (код, разобранное тело)."""
    body = raw if raw is not None else json.dumps(payload).encode()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    head = f"{method} / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(body) if length is None else length}\r\n"
    if token:
        head += f"Authorization: Bearer {token}\r\n"
    writer.write(head.encode() + b"\r\n" + body)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    status = int(data.split(b" ", 2)[1])
    text = data.split(b"\r\n\r\n", 1)[1]
    return status, json.loads(text) if text else None


def rpc_call(method, *params, rid=1):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": list(params)}


class RpcTests(NetTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        p = mock.patch.object(wallet_mod, "KDF_N", 2**10)
        p.start()
        self.addCleanup(p.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.wallet, _ = Wallet.create(Path(tmp.name) / "w.json", "пароль-12345")
        self.addr = self.wallet.addresses[0]
        chain = Blockchain(GENESIS, time_func=lambda: NOW)
        for _ in range(5):   # награды на адрес кошелька; зрелость в тестах 3
            chain.add_block(build(chain, chain.tip, address=self.addr))
        self.node = await self.make_node(chain=chain)
        self.stop_event = asyncio.Event()
        self.server = RpcServer(self.node, self.wallet, TOKEN, port=0, stop_event=self.stop_event)
        await self.server.start()

    async def asyncTearDown(self):
        await self.server.stop()
        await super().asyncTearDown()

    async def ask(self, method, *params):
        status, reply = await http(self.server.port, rpc_call(method, *params))
        self.assertEqual(status, 200)
        return reply

    # ---------------------------------------------------------------- HTTP-уровень

    async def test_auth_and_http_limits(self):
        self.assertEqual((await http(self.server.port, rpc_call("getblockcount"), token=None))[0], 401)
        self.assertEqual((await http(self.server.port, rpc_call("getblockcount"), token="неверный"))[0], 401)
        self.assertEqual((await http(self.server.port, raw=b"", method="GET"))[0], 405)
        self.assertEqual((await http(self.server.port, raw=b"x", length=MAX_BODY + 1))[0], 413)

    async def test_json_errors(self):
        status, reply = await http(self.server.port, raw="{не json".encode())
        self.assertEqual((status, reply["error"]["code"]), (200, -32700))
        for bad in ({"id": 1}, {"jsonrpc": "2.0", "id": 1, "method": 5}, [], 7):
            _, reply = await http(self.server.port, bad)
            self.assertEqual((reply[0] if isinstance(reply, list) else reply)["error"]["code"], -32600)
        self.assertEqual((await self.ask("нет_такого"))["error"]["code"], -32601)
        self.assertEqual((await self.ask("getblockhash"))["error"]["code"], -32602)       # нет параметра
        self.assertEqual((await self.ask("getblockhash", 1, 2))["error"]["code"], -32602)  # лишний
        _, big = await http(self.server.port, [rpc_call("getblockcount")] * 21)
        self.assertEqual(big["error"]["code"], -32600)

    async def test_batch_and_named_params(self):
        _, reply = await http(self.server.port, [rpc_call("getblockcount", rid=1), rpc_call("getbestblockhash", rid=2)])
        self.assertEqual([r["id"] for r in reply], [1, 2])
        self.assertEqual(reply[0]["result"], 5)
        _, named = await http(self.server.port, {"jsonrpc": "2.0", "id": 3, "method": "getblockhash", "params": {"height": 2}})
        self.assertEqual(len(named["result"]), 64)

    # ---------------------------------------------------------------- цепь

    async def test_chain_queries(self):
        info = (await self.ask("getinfo"))["result"]
        self.assertEqual((info["height"], info["mining"], info["peers"]), (5, False, 0))
        tip = (await self.ask("getbestblockhash"))["result"]
        self.assertEqual((await self.ask("getblockhash", 5))["result"], tip)
        self.assertTrue((await self.ask("getblock", tip))["result"])
        self.assertIn("error", await self.ask("getblock", "ab"))
        self.assertIn("error", await self.ask("getblock", "zz"))
        self.assertIn("error", await self.ask("getblockhash", 99))
        self.assertIn("error", await self.ask("getblockhash", "5"))
        self.assertIn("error", await self.ask("getblockhash", True))

    # ---------------------------------------------------------------- кошелёк

    async def test_balance_and_new_address(self):
        total = (await self.ask("getbalance"))["result"]
        self.assertEqual(total, self.node.chain.balance(self.addr))
        self.assertEqual((await self.ask("getaddressbalance", self.addr))["result"], total)
        self.assertIn("error", await self.ask("getaddressbalance", "мусор"))
        new = (await self.ask("getnewaddress"))["result"]
        self.assertIn(new, (await self.ask("listaddresses"))["result"])
        self.assertEqual(len((await self.ask("listunspent"))["result"]), 3)  # зрелы выходы блоков 1–3

    async def test_send_enters_mempool(self):
        other = Wallet.create(Path(self.wallet.path).with_name("o.json"), "пароль-12345")[0].addresses[0]
        txid = (await self.ask("sendtoaddress", other, 50_000))["result"]
        self.assertEqual(len(txid), 64)
        self.assertEqual((await self.ask("getmempoolinfo"))["result"]["size"], 1)
        self.assertEqual((await self.ask("getrawmempool"))["result"], [txid])
        for args in ((other, 0), (other, 1.5), (other, "5"), ("мусор", 1000), (other, 10**30)):
            self.assertIn("error", await self.ask("sendtoaddress", *args), args)

    async def test_send_rejected_by_policy_reports_code(self):
        other = Wallet.create(Path(self.wallet.path).with_name("o.json"), "пароль-12345")[0].addresses[0]
        reply = await self.ask("sendtoaddress", other, 50_000, 0)   # комиссия 0 < минимума пула
        self.assertIn("low_fee", reply["error"]["message"])

    async def test_no_wallet(self):
        server = RpcServer(self.node, None, TOKEN, port=0)
        await server.start()
        self.addCleanup(server.stop)
        _, reply = await http(server.port, rpc_call("getbalance"))
        self.assertIn("кошельк", reply["error"]["message"])
        _, ok = await http(server.port, rpc_call("getblockcount"))
        self.assertEqual(ok["result"], 5)

    # ---------------------------------------------------------------- майнер и остановка

    async def test_mining_extends_chain(self):
        self.assertEqual((await self.ask("startmining"))["result"], self.addr)
        self.assertIn("error", await self.ask("startmining"))   # второй запуск отклонён
        self.assertTrue(await until(lambda: self.node.chain.height >= 7, timeout=20))
        info = (await self.ask("getmininginfo"))["result"]
        self.assertTrue(info["running"] and info["blocks_found"] >= 2)
        self.assertTrue((await self.ask("stopmining"))["result"])
        h = self.node.chain.height
        await asyncio.sleep(0.5)
        self.assertEqual(self.node.chain.height, h)   # после остановки блоки не растут
        self.assertFalse((await self.ask("getmininginfo"))["result"]["running"])

    async def test_stop_sets_event(self):
        await self.ask("stop")
        self.assertTrue(self.stop_event.is_set())


class StorageThreadTests(NetTestCase):
    async def test_node_writes_sqlite_chain_from_worker_thread(self):
        """Регресс v0.6.0: цепь с SQLite создаётся в главном потоке, а блоки пишет рабочий поток ноды."""
        with tempfile.TemporaryDirectory() as tmp:
            chain = Blockchain(GENESIS, storage=Path(tmp) / "chain.db", time_func=lambda: NOW)
            node = await self.make_node(chain=chain)
            await node.submit_block(build(chain, chain.tip))
            self.assertEqual(chain.height, 1)
            await node.stop()
            self.nodes.remove(node)
            chain.close()


class CliHelperTests(NetTestCase):
    async def test_arc_parsing(self):
        self.assertEqual(parse_arc("1.5"), 1_500_000_000)
        self.assertEqual(parse_arc("0.000000001"), 1)
        for bad in ("0", "-1", "0.0000000001", "abc", "1e-10"):
            with self.assertRaises(ValueError):
                parse_arc(bad)
        self.assertEqual(format_arc(1_500_000_000), "1.500000000 ARC")
