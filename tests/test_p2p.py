"""Интеграционные тесты P2P: настоящие сокеты на localhost, лёгкая сложность, «злые» пиры."""

import asyncio
import time

import consensus
import params
import protocol as pr
from block import Block, BlockHeader
from blockchain import Blockchain
from merkle import merkle_root
from miner import mine_block
from netcrypto import SecureChannel
from tests.netutil import NetTestCase, RawPeer, light_chain, until
from tests.test_blockchain import EASY, GENESIS, NOW, build, spend
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class SyncAndRelayTest(NetTestCase):
    async def test_initial_sync_and_block_relay(self):
        a = await self.make_node(15)
        b = await self.make_node(0)
        peer = await b.connect("127.0.0.1", a.listen_port)
        self.assertIsNotNone(peer)
        self.assertTrue(await until(lambda: b.chain.height == 15))
        self.assertEqual(a.chain.tip_hash, b.chain.tip_hash)
        block = build(a.chain, a.chain.tip)
        await a.submit_block(block)
        self.assertTrue(await until(lambda: b.chain.height == 16))

    async def test_sync_spans_several_header_batches(self):
        from unittest import mock
        with mock.patch.object(pr, "MAX_HEADERS", 4), mock.patch("blockchain.MAX_HEADERS_PER_REQUEST", 4), \
                mock.patch.object(pr, "MAX_PAYLOAD", {**pr.MAX_PAYLOAD, pr.HEADERS: 2 + 4 * 84}):
            a = await self.make_node(14)
            b = await self.make_node(0)
            await b.connect("127.0.0.1", a.listen_port)
            self.assertTrue(await until(lambda: b.chain.height == 14, timeout=10))

    async def test_reorg_to_longer_chain_from_peer(self):
        a = await self.make_node(12)
        shared = light_chain(0)
        for h in range(1, 6):
            shared.add_block(a.chain.get_block_by_height(h))
        for _ in range(3):
            shared.add_block(build(shared, shared.tip, message=b"my fork"))
        b = await self.make_node(chain=shared)
        self.assertEqual(b.chain.height, 8)
        await b.connect("127.0.0.1", a.listen_port)
        self.assertTrue(await until(lambda: b.chain.tip_hash == a.chain.tip_hash))

    async def test_transaction_relay(self):
        a = await self.make_node(5)
        b = await self.make_node(0)
        await b.connect("127.0.0.1", a.listen_port)
        self.assertTrue(await until(lambda: b.chain.height == 5))
        tx = spend(a.chain.get_block_by_height(1))
        await a.submit_tx(tx)
        self.assertTrue(await until(lambda: tx.txid in b.mempool))

    async def test_new_block_reaches_peer_through_third_node(self):
        a = await self.make_node(3)
        b = await self.make_node(0)
        c = await self.make_node(0)
        await b.connect("127.0.0.1", a.listen_port)
        await c.connect("127.0.0.1", b.listen_port)
        self.assertTrue(await until(lambda: c.chain.height == 3))
        await a.submit_block(build(a.chain, a.chain.tip))
        self.assertTrue(await until(lambda: c.chain.height == 4))


class ConnectionLimitsTest(NetTestCase):
    async def test_self_connection_refused(self):
        a = await self.make_node(0)
        self.assertIsNone(await a.connect("127.0.0.1", a.listen_port))

    async def test_pinned_identity_mismatch_refused(self):
        a = await self.make_node(0)
        b = await self.make_node(0)
        self.assertIsNone(await b.connect("127.0.0.1", a.listen_port, expected_id=bytes(20)))
        self.assertIsNotNone(await b.connect("127.0.0.1", a.listen_port, expected_id=a.node_id))

    async def test_per_ip_limit(self):
        a = await self.make_node(0, max_per_ip=1)
        p1 = await RawPeer.connect(a)
        await until(lambda: len(a.ready_peers) == 1)
        p2 = None
        try:
            p2 = await RawPeer.connect(a, handshake=False)
        except Exception:   # noqa: BLE001 — соединение закрыто до рукопожатия: это и ожидается
            pass
        if p2 is not None:
            self.assertTrue(await p2.wait_closed())
        self.assertEqual(len(a.peers), 1)

    async def test_inbound_slots_limit_without_evicting_existing(self):
        a = await self.make_node(0, max_inbound=2, max_per_ip=10)
        p1 = await RawPeer.connect(a)
        p2 = await RawPeer.connect(a, nonce=2)
        await until(lambda: len(a.ready_peers) == 2)
        try:
            p3 = await RawPeer.connect(a, handshake=False)
            self.assertTrue(await p3.wait_closed())
        except Exception:   # noqa: BLE001
            pass
        self.assertEqual(len(a.ready_peers), 2)
        await p1.send(pr.PING, pr.encode_nonce(1))      # старые соединения живы
        self.assertEqual((await p1.recv_until(pr.PONG)), pr.encode_nonce(1))

    async def test_handshake_timeout_frees_slot(self):
        a = await self.make_node(0, handshake_timeout=0.3, max_pending_handshakes=1)
        reader, writer = await asyncio.open_connection("127.0.0.1", a.listen_port)   # молчим
        await asyncio.sleep(0.1)
        self.assertEqual(a._pending, 1)
        self.assertTrue(await until(lambda: a._pending == 0, timeout=2))
        writer.close()
        self.assertIsNotNone(await RawPeer.connect(a))          # слот снова свободен

    async def test_pending_handshake_limit(self):
        a = await self.make_node(0, handshake_timeout=2, max_pending_handshakes=2)
        conns = [await asyncio.open_connection("127.0.0.1", a.listen_port) for _ in range(2)]
        await asyncio.sleep(0.1)
        r, w = await asyncio.open_connection("127.0.0.1", a.listen_port)
        self.assertEqual(await asyncio.wait_for(r.read(10), 2), b"")     # третьего закрыли сразу
        for _, w2 in conns:
            w2.close()
        w.close()

    async def test_banned_ip_is_refused(self):
        a = await self.make_node(0)
        a.bans.ban("127.0.0.1", 60)
        reader, writer = await asyncio.open_connection("127.0.0.1", a.listen_port)
        self.assertEqual(await asyncio.wait_for(reader.read(10), 2), b"")
        writer.close()

    async def test_wrong_genesis_disconnects_without_ban(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a, handshake=False)
        v = pr.Version(1, 1, int(time.time()), 5, 0, 0, b"\x99" * 32, "/x/")
        await raw.send(pr.VERSION, v.encode())
        self.assertTrue(await raw.wait_closed())
        self.assertFalse(a.bans.is_banned("127.0.0.1"))

    async def test_duplicate_identity_refused(self):
        a = await self.make_node(0, max_per_ip=5)
        key = Ed25519PrivateKey.generate()
        p1 = await RawPeer.connect(a, identity=key)
        await until(lambda: len(a.ready_peers) == 1)
        p2 = await RawPeer.connect(a, identity=key, handshake=False)
        await p2.send(pr.VERSION, pr.Version(1, 1, 1, 7, 0, 0, a.chain.genesis_hash, "/x/").encode())
        self.assertTrue(await p2.wait_closed())
        self.assertEqual(len(a.ready_peers), 1)


class MisbehaviorTest(NetTestCase):
    async def test_message_before_handshake_bans(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a, handshake=False)
        await raw.send(pr.PING, pr.encode_nonce(1))
        self.assertTrue(await raw.wait_closed())
        self.assertTrue(a.bans.is_banned("127.0.0.1"))

    async def test_unknown_command_bans(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a)
        await raw.send_raw(b"bogus".ljust(12, b"\0") + b"data")
        self.assertTrue(await raw.wait_closed())
        self.assertTrue(a.bans.is_banned("127.0.0.1"))

    async def test_malformed_payload_bans(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a)
        await raw.send(pr.INV, b"\xff\xff\xff\xff")
        self.assertTrue(await raw.wait_closed())
        self.assertTrue(a.bans.is_banned("127.0.0.1"))

    async def test_oversized_frame_before_handshake(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a, handshake=False)
        raw.ch.send_frame(b"z" * 5000)
        await raw.ch.drain()
        self.assertTrue(await raw.wait_closed())

    async def test_duplicate_version_bans(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a)
        await raw.send(pr.VERSION, pr.Version(1, 1, 1, 77, 0, 0, a.chain.genesis_hash, "/x/").encode())
        self.assertTrue(await raw.wait_closed())
        self.assertTrue(a.bans.is_banned("127.0.0.1"))

    async def test_flood_is_punished(self):
        a = await self.make_node(0, msg_rate=0.001, msg_burst=20)
        raw = await RawPeer.connect(a)
        try:
            for i in range(200):
                await raw.send(pr.PING, pr.encode_nonce(i))
        except Exception:   # noqa: BLE001 — сервер мог закрыть соединение посреди отправки
            pass
        self.assertTrue(await until(lambda: a.bans.is_banned("127.0.0.1"), timeout=3))

    async def test_unsolicited_block_scores_then_bans(self):
        a = await self.make_node(2)
        raw = await RawPeer.connect(a)
        block = build(a.chain, a.chain.tip)
        for _ in range(5):
            try:
                await raw.send(pr.BLOCK, block.to_bytes())
            except Exception:   # noqa: BLE001
                break
        self.assertTrue(await until(lambda: a.bans.is_banned("127.0.0.1")))
        self.assertEqual(a.chain.height, 2)              # блок без запроса не принят

    async def test_unsolicited_headers_and_tx_ignored(self):
        a = await self.make_node(3)
        raw = await RawPeer.connect(a)
        await raw.send(pr.HEADERS, pr.encode_headers([a.chain.get_block_by_height(1).header]))
        await raw.send(pr.TX, spend(a.chain.get_block_by_height(1)).to_bytes())
        await asyncio.sleep(0.3)
        self.assertEqual(len(a.mempool), 0)
        peer = a.peers[0]
        self.assertGreaterEqual(peer.score, 2 * 20)

    async def _serve_block_request(self, a, raw, make_payload):
        """raw анонсирует блок, получает getdata и отвечает ``make_payload``."""
        await raw.send(pr.INV, pr.encode_inv([(pr.INV_BLOCK, b"\x42" * 32)]))
        getdata = pr.parse_inv(await raw.recv_until(pr.GETDATA))
        self.assertEqual(getdata, [(pr.INV_BLOCK, b"\x42" * 32)])

    async def test_invalid_block_bans(self):
        """Блок с правильным PoW, но неверными bits: пир заранее обязан знать хеш, поэтому анонсируем настоящий."""
        a = await self.make_node(2)
        parent = a.chain.tip
        bad = build(a.chain, parent, bits=consensus.target_to_bits(EASY // 2))   # не те bits
        raw = await RawPeer.connect(a)
        await raw.send(pr.INV, pr.encode_inv([(pr.INV_BLOCK, bad.hash)]))
        await raw.recv_until(pr.GETDATA)
        await raw.send(pr.BLOCK, bad.to_bytes())
        self.assertTrue(await raw.wait_closed())
        self.assertTrue(a.bans.is_banned("127.0.0.1"))
        self.assertEqual(a.chain.height, 2)

    async def test_malformed_block_bans(self):
        a = await self.make_node(1)
        raw = await RawPeer.connect(a)
        junk = b"\x07" * 100
        from block import header_hash
        await raw.send(pr.INV, pr.encode_inv([(pr.INV_BLOCK, header_hash(junk[:84]))]))
        await raw.recv_until(pr.GETDATA)
        await raw.send(pr.BLOCK, junk)
        self.assertTrue(await raw.wait_closed())
        self.assertTrue(a.bans.is_banned("127.0.0.1"))

    async def test_invalid_transaction_scores_and_bans(self):
        a = await self.make_node(5)
        raw = await RawPeer.connect(a)
        tx = spend(a.chain.get_block_by_height(1))
        tx.inputs[0].signature = bytes(64)               # подпись испорчена
        for _ in range(2):
            await raw.send(pr.INV, pr.encode_inv([(pr.INV_TX, tx.txid)]))
            try:
                await raw.recv_until(pr.GETDATA, timeout=1)
                await raw.send(pr.TX, tx.to_bytes())
            except Exception:   # noqa: BLE001
                break
            await asyncio.sleep(0.1)
            a._recent_rejects.clear()                     # чтобы нода запросила снова
        self.assertTrue(await until(lambda: a.bans.is_banned("127.0.0.1")))
        self.assertEqual(len(a.mempool), 0)

    async def test_policy_rejection_is_not_punished(self):
        """Транзакция с низкой комиссией — вопрос политики, а не нарушение."""
        a = await self.make_node(5)
        raw = await RawPeer.connect(a)
        tx = spend(a.chain.get_block_by_height(1), amount=params.INITIAL_REWARD)   # комиссия 0
        await raw.send(pr.INV, pr.encode_inv([(pr.INV_TX, tx.txid)]))
        await raw.recv_until(pr.GETDATA)
        await raw.send(pr.TX, tx.to_bytes())
        await asyncio.sleep(0.3)
        self.assertFalse(a.bans.is_banned("127.0.0.1"))
        self.assertEqual(a.peers[0].score, 0)

    async def test_fake_headers_with_bad_pow_ban(self):
        """Пир отвечает на наш getheaders заголовками без работы."""
        a = await self.make_node(0)
        raw = await RawPeer.connect(a, height=5)           # заявляет высоту 5 -> нода просит заголовки
        await raw.recv_until(pr.GETHEADERS)
        tip = a.chain.tip
        cb_hash = b"\x01" * 32
        h = BlockHeader(tip.hash, cb_hash, tip.timestamp + 120, a.chain._expected_bits(tip), 0)
        while consensus.hash_to_int(h.hash) <= EASY:
            h.nonce += 1
        await raw.send(pr.HEADERS, pr.encode_headers([h]))
        self.assertTrue(await raw.wait_closed())
        self.assertTrue(a.bans.is_banned("127.0.0.1"))

    async def test_low_work_headers_do_not_trigger_block_download(self):
        a = await self.make_node(6)
        raw = await RawPeer.connect(a, height=1)
        await raw.send(pr.GETHEADERS, pr.encode_getheaders([a.chain.genesis_hash]))
        headers = pr.parse_headers(await raw.recv_until(pr.HEADERS))
        self.assertEqual(len(headers), 6)
        await raw.send(pr.INV, pr.encode_inv([]))
        # а теперь «пир» шлёт нам заголовки в ответ на наш запрос — цепочка короче нашей
        b = await self.make_node(2)
        raw2 = await RawPeer.connect(b, height=5)
        await raw2.recv_until(pr.GETHEADERS)
        await raw2.send(pr.HEADERS, pr.encode_headers([a.chain.get_block_by_height(1).header]))
        await asyncio.sleep(0.3)
        self.assertEqual(b.peers[0].score, 0)
        self.assertFalse(b.peers[0].fetch_queue)
        self.assertEqual(len(b._block_requested), 0)


class LivenessTest(NetTestCase):
    async def test_ping_pong(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a)
        await raw.send(pr.PING, pr.encode_nonce(42))
        self.assertEqual(await raw.recv_until(pr.PONG), pr.encode_nonce(42))

    async def test_missing_pong_disconnects(self):
        a = await self.make_node(0, ping_interval=0.2, ping_timeout=0.2)
        raw = await RawPeer.connect(a)
        await raw.recv_until(pr.PING)
        self.assertTrue(await raw.wait_closed(3))          # pong не отправляем

    async def test_stalled_block_download_disconnects(self):
        a = await self.make_node(0, block_timeout=0.3)
        raw = await RawPeer.connect(a)
        await raw.send(pr.INV, pr.encode_inv([(pr.INV_BLOCK, b"\x42" * 32)]))
        await raw.recv_until(pr.GETDATA)
        self.assertTrue(await raw.wait_closed(3))          # блок не отдаём

    async def test_notfound_clears_request(self):
        a = await self.make_node(0, block_timeout=30)
        raw = await RawPeer.connect(a)
        await raw.send(pr.INV, pr.encode_inv([(pr.INV_BLOCK, b"\x42" * 32)]))
        await raw.recv_until(pr.GETDATA)
        await raw.send(pr.NOTFOUND, pr.encode_inv([(pr.INV_BLOCK, b"\x42" * 32)]))
        await asyncio.sleep(0.2)
        self.assertEqual(len(a._block_requested), 0)
        self.assertEqual(len(a.ready_peers), 1)

    async def test_serves_only_active_chain_blocks_and_notfound(self):
        a = await self.make_node(4)
        raw = await RawPeer.connect(a)
        have = a.chain.get_block_by_height(2)
        await raw.send(pr.GETDATA, pr.encode_inv([(pr.INV_BLOCK, have.hash), (pr.INV_BLOCK, b"\x01" * 32)]))
        self.assertEqual(await raw.recv_until(pr.BLOCK), have.to_bytes())
        self.assertEqual(pr.parse_inv(await raw.recv_until(pr.NOTFOUND)), [(pr.INV_BLOCK, b"\x01" * 32)])

    async def test_getaddr_answered_once_to_inbound_only(self):
        a = await self.make_node(0)
        a.addrman.add("127.0.0.1", 9999, int(time.time()))
        raw = await RawPeer.connect(a)
        await raw.send(pr.GETADDR)
        self.assertEqual(len(pr.parse_addr(await raw.recv_until(pr.ADDR))), 1)
        await raw.send(pr.GETADDR)
        with self.assertRaises(asyncio.TimeoutError):
            await raw.recv_until(pr.ADDR, timeout=0.4)

    async def test_unsolicited_big_addr_is_penalized_and_small_is_bounded(self):
        a = await self.make_node(0)
        raw = await RawPeer.connect(a)
        now = int(time.time())
        await raw.send(pr.ADDR, pr.encode_addr([pr.NetAddr(now, f"127.0.{i // 250}.{i % 250 + 1}", 1000) for i in range(50)]))
        await asyncio.sleep(0.2)
        self.assertEqual(a.peers[0].score, 20)
        self.assertEqual(len(a.addrman), 0)

    async def test_addr_poisoning_limited_per_source(self):
        a = await self.make_node(0)
        a.addrman.max_per_source = 3
        a.addrman.max_per_group = 100
        raw = await RawPeer.connect(a)
        now = int(time.time())
        await raw.send(pr.ADDR, pr.encode_addr([pr.NetAddr(now, f"127.0.0.{i + 1}", 1000) for i in range(10)]))
        await asyncio.sleep(0.2)
        self.assertEqual(len(a.addrman), 3)


class EncryptionOnTheWireTest(NetTestCase):
    async def test_traffic_is_not_readable_by_an_eavesdropper(self):
        a = await self.make_node(6)
        captured = bytearray()

        async def pipe(r, w):
            try:
                while data := await r.read(65536):
                    captured.extend(data)
                    w.write(data)
                    await w.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                w.close()

        async def on_conn(cr, cw):
            sr, sw = await asyncio.open_connection("127.0.0.1", a.listen_port)
            await asyncio.gather(pipe(cr, sw), pipe(sr, cw))

        proxy = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        self.addCleanup(proxy.close)
        b = await self.make_node(0)
        peer = await b.connect("127.0.0.1", proxy.sockets[0].getsockname()[1])
        self.assertIsNotNone(peer)
        self.assertTrue(await until(lambda: b.chain.height == 6))
        data = bytes(captured)
        self.assertGreater(len(data), 1000)
        self.assertNotIn(a.chain.genesis_hash, data)
        self.assertNotIn(a.chain.tip_hash, data)
        self.assertNotIn(b"/arcoin", data)

    async def test_active_mitm_tampering_breaks_session(self):
        a = await self.make_node(0)
        flipped = {"done": False}

        async def pipe(r, w, tamper):
            try:
                seen = 0
                while data := await r.read(65536):
                    seen += len(data)
                    if tamper and seen > 200 and not flipped["done"]:
                        data = data[:-1] + bytes([data[-1] ^ 1])
                        flipped["done"] = True
                    w.write(data)
                    await w.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                w.close()

        async def on_conn(cr, cw):
            sr, sw = await asyncio.open_connection("127.0.0.1", a.listen_port)
            await asyncio.gather(pipe(cr, sw, True), pipe(sr, cw, False))

        proxy = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        self.addCleanup(proxy.close)
        b = await self.make_node(3)
        await b.connect("127.0.0.1", proxy.sockets[0].getsockname()[1], wait_ready=False)
        self.assertTrue(await until(lambda: flipped["done"], timeout=3))
        self.assertTrue(await until(lambda: not [p for p in a.peers if not p.closed], timeout=3))
        self.assertEqual(a.chain.height, 0)


class PersistenceTest(NetTestCase):
    async def test_identity_bans_and_addresses_survive_restart(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            data = Path(d)
            a = await self.make_node(0, datadir=data)
            first_id = a.node_id
            a.bans.ban("203.0.113.7", 3600)
            a.addrman.add("127.0.0.1", 4242, int(time.time()))
            await a.stop()
            self.nodes.remove(a)
            b = await self.make_node(0, datadir=data)
            self.assertEqual(b.node_id, first_id)
            self.assertTrue(b.bans.is_banned("203.0.113.7"))
            self.assertIn(("127.0.0.1", 4242), b.addrman)

    async def test_datadir_is_created_on_demand(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            node = await self.make_node(0, datadir=Path(d) / "new" / "dir")
            self.assertTrue((Path(d) / "new" / "dir" / "identity.key").exists())
            self.assertEqual((Path(d) / "new" / "dir" / "identity.key").stat().st_mode & 0o777, 0o600)
