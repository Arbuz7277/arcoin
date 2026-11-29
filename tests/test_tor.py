"""Tor/onion: адреса, SOCKS5, формат addr, поиск/запуск Tor, нода через «поддельный Tor» (без настоящей сети Tor)."""

import asyncio
import os
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import netguard
import onion
import protocol as pr
import tor
from tests.netutil import NetTestCase, until

KEY_A, KEY_B = bytes(range(32)), bytes([7]) * 32
ONION_A, ONION_B = onion.pubkey_to_onion(KEY_A), onion.pubkey_to_onion(KEY_B)


class FakeTor:
    """Мини-SOCKS5: любой запрошенный хост отправляет на заданный локальный порт (как будто это onion-служба)."""

    def __init__(self, routes: dict[str, int], fail_code: int | None = None):
        self.routes, self.fail_code, self.requests = routes, fail_code, []
        self.server = None

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def stop(self):
        self.server.close()

    async def _handle(self, r, w):
        try:
            ver, n = await r.readexactly(2)
            methods = await r.readexactly(n)
            if 2 in methods:
                w.write(b"\x05\x02")
                await r.readexactly(1)
                ul = (await r.readexactly(1))[0]
                user = await r.readexactly(ul)
                pl = (await r.readexactly(1))[0]
                await r.readexactly(pl)
                w.write(b"\x01\x00")
            else:
                w.write(b"\x05\x00")
                user = b""
            _, cmd, _, atyp = await r.readexactly(4)
            if atyp == 3:
                host = (await r.readexactly((await r.readexactly(1))[0])).decode()
            elif atyp == 1:
                host = ".".join(map(str, await r.readexactly(4)))
            else:
                host = (await r.readexactly(16)).hex()
            (port,) = struct.unpack(">H", await r.readexactly(2))
            self.requests.append((host, port, user))
            if self.fail_code is not None:
                w.write(bytes([5, self.fail_code, 0, 1]) + bytes(6))
                await w.drain()
                w.close()
                return
            target = self.routes.get(host)
            if target is None:
                w.write(b"\x05\x04\x00\x01" + bytes(6))
                await w.drain()
                w.close()
                return
            tr, tw = await asyncio.open_connection("127.0.0.1", target)
            w.write(b"\x05\x00\x00\x01" + bytes(6))
            await w.drain()

            async def pipe(a, b):
                try:
                    while data := await a.read(65536):
                        b.write(data)
                        await b.drain()
                except (ConnectionError, OSError):
                    pass
                finally:
                    b.close()
            await asyncio.gather(pipe(r, tw), pipe(tr, w))
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            w.close()


class OnionAddressTests(unittest.TestCase):
    def test_roundtrip_and_validation(self):
        self.assertTrue(onion.is_onion(ONION_A))
        self.assertEqual(onion.onion_to_pubkey(ONION_A), KEY_A)
        self.assertEqual(len(ONION_A), 62)

    def test_rejects_garbage(self):
        bad = [ONION_A[:-1], ONION_A.upper(), ONION_A.replace(".onion", ".onio"), "x" * 56 + ".onion", "a" * 16 + ".onion",
               ONION_A[:10] + ("a" if ONION_A[10] != "a" else "b") + ONION_A[11:], "", None, 5, "8.8.8.8", "example.com"]
        for b in bad:
            self.assertFalse(onion.is_onion(b), b)
        with self.assertRaises(ValueError):
            onion.onion_to_pubkey("example.com")
        with self.assertRaises(ValueError):
            onion.pubkey_to_onion(b"short")


class AddrFormatTests(unittest.TestCase):
    def test_roundtrip_mixed(self):
        addrs = [pr.NetAddr(1_700_000_000, "8.8.8.8", 28333), pr.NetAddr(1_700_000_001, ONION_A, 28333),
                 pr.NetAddr(1_700_000_002, "2001:db8::1", 1234)]
        self.assertEqual(pr.parse_addr(pr.encode_addr(addrs)), addrs)

    def test_unknown_network_and_truncation(self):
        raw = struct.pack(">H", 1) + struct.pack(">Q", 1) + b"\x09" + bytes(16) + b"\x00\x01"
        with self.assertRaises(pr.ProtocolError):
            pr.parse_addr(raw)
        good = pr.encode_addr([pr.NetAddr(1, ONION_A, 5)])
        for bad in (good[:-1], good + b"x", good[:12]):
            with self.assertRaises(pr.ProtocolError):
                pr.parse_addr(bad)

    def test_max_payload_fits_full_onion_list(self):
        full = pr.encode_addr([pr.NetAddr(1, ONION_A, 1)] * pr.MAX_ADDR)
        self.assertLessEqual(len(full), pr.MAX_PAYLOAD[pr.ADDR])


class AddrManagerOnionTests(unittest.TestCase):
    def test_onion_accepted_without_private_flag_and_garbage_rejected(self):
        am = netguard.AddrManager(now=lambda: 1_700_000_000)
        self.assertTrue(am.add(ONION_A, 28333, 1_700_000_000))
        self.assertFalse(am.add("notonion.onion", 28333, 1_700_000_000))
        self.assertFalse(am.add("127.0.0.1", 28333, 1_700_000_000))

    def test_select_skips_onion_without_tor(self):
        am = netguard.AddrManager(now=lambda: 1_700_000_000)
        am.add(ONION_A, 28333, 1_700_000_000)
        self.assertIsNone(am.select(set(), onion_ok=False))
        self.assertIsNotNone(am.select(set(), onion_ok=True))

    def test_save_load(self):
        with tempfile.TemporaryDirectory() as d:
            am = netguard.AddrManager(now=lambda: 1_700_000_000)
            am.add(ONION_A, 28333, 1_700_000_000)
            am.save(Path(d) / "p.json")
            am2 = netguard.AddrManager(now=lambda: 1_700_000_000)
            am2.load(Path(d) / "p.json")
            self.assertIn((ONION_A, 28333), am2)


class Socks5Tests(unittest.IsolatedAsyncioTestCase):
    async def test_connect_through_proxy_with_domain_and_isolation_credentials(self):
        echo = await asyncio.start_server(lambda r, w: (w.write(b"hi"), w.close()), "127.0.0.1", 0)
        ft = FakeTor({ONION_A: echo.sockets[0].getsockname()[1]})
        port = await ft.start()
        try:
            r, w = await onion.socks5_connect(("127.0.0.1", port), ONION_A, 28333, timeout=3)
            self.assertEqual(await r.read(2), b"hi")
            w.close()
            await onion.socks5_connect(("127.0.0.1", port), ONION_A, 28333, timeout=3)
            (host, p, user1), (_, _, user2) = ft.requests
            self.assertEqual((host, p), (ONION_A, 28333))      # имя ушло прокси строкой, не резолвилось у нас
            self.assertNotEqual(user1, user2)                  # у каждого соединения своя цепочка
        finally:
            await ft.stop()
            echo.close()

    async def test_errors_are_oserrors_with_text(self):
        ft = FakeTor({}, fail_code=0xF0)
        port = await ft.start()
        try:
            with self.assertRaises(onion.SocksError) as cm:
                await onion.socks5_connect(("127.0.0.1", port), ONION_A, 1, timeout=3)
            self.assertIn("onion", str(cm.exception))
            self.assertIsInstance(cm.exception, OSError)
        finally:
            await ft.stop()

    async def test_not_a_socks_server(self):
        srv = await asyncio.start_server(lambda r, w: (w.write(b"HTTP/1.1 400\r\n\r\n"), w.close()), "127.0.0.1", 0)
        try:
            with self.assertRaises(OSError):
                await onion.socks5_connect(("127.0.0.1", srv.sockets[0].getsockname()[1]), "a.onion", 1, timeout=3)
        finally:
            srv.close()


class NodeOverTorTests(NetTestCase):
    async def test_outbound_to_onion_through_socks_and_self_announce(self):
        a = await self.make_node(6, onion_listen_port=0, onion_address=ONION_A)
        ft = FakeTor({ONION_A: a.onion_port})
        socks_port = await ft.start()
        self.addCleanup(ft.stop)
        b = await self.make_node(0, listen=False)
        # без Tor onion недоступен — и это не ошибка
        self.assertIsNone(await b.connect(ONION_A, 28333))
        b.set_tor(("127.0.0.1", socks_port), None)
        peer = await b.connect(ONION_A, 28333)
        self.assertIsNotNone(peer)
        self.assertTrue(await until(lambda: b.chain.height == 6))
        self.assertTrue(peer.via_proxy)
        a_peer = next(p for p in a.peers if p.inbound)
        self.assertTrue(a_peer.onion_in)
        self.assertTrue(a_peer.host.startswith("onion-in-"))
        # нода A после рукопожатия сообщила свой onion-адрес
        self.assertTrue(await until(lambda: (ONION_A, 28333) in b.addrman))

    async def test_onion_inbound_slots_limited_and_no_ip_ban(self):
        a = await self.make_node(0, onion_listen_port=0, max_inbound_onion=1)
        ft = FakeTor({ONION_A: a.onion_port})
        socks_port = await ft.start()
        self.addCleanup(ft.stop)
        b = await self.make_node(0, listen=False)
        c = await self.make_node(0, listen=False)
        b.set_tor(("127.0.0.1", socks_port), None)
        c.set_tor(("127.0.0.1", socks_port), None)
        self.assertIsNotNone(await b.connect(ONION_A, 28333))
        self.assertIsNone(await c.connect(ONION_A, 28333))        # второй onion-слот занят
        peer = next(p for p in a.peers if p.onion_in)
        peer.misbehaving(200, "тест")
        self.assertTrue(peer.closed)
        self.assertFalse(a.bans.is_banned("127.0.0.1"))            # 127.0.0.1 — это Tor, баним нельзя
        self.assertEqual(len(a.bans), 0)

    async def test_proxy_only_never_connects_directly(self):
        a = await self.make_node(0)
        b = await self.make_node(0, listen=False, proxy_only=True)
        self.assertIsNone(await b.connect("127.0.0.1", a.listen_port))   # Tor нет — прямого соединения тоже нет
        self.assertEqual(len(a.peers), 0)

    async def test_bad_onion_from_peer_is_not_stored(self):
        a = await self.make_node(0)
        self.assertFalse(a.addrman.add("evil" * 14 + ".onion", 28333, 1_700_000_000))


class TorManagerTests(unittest.IsolatedAsyncioTestCase):
    def test_find_binary_prefers_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "tor-bundle" / "tor" / tor._exe()
            exe.parent.mkdir(parents=True)
            exe.write_text("x")
            self.assertEqual(tor.find_tor_binary(Path(d)), exe)

    def test_torrc_has_hidden_service_and_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            m = tor.TorManager(Path(d), hs_local_port=45678, hs_port=28333, bridges=("obfs4 1.2.3.4:443 FP cert=x iat-mode=0",))
            text = m._torrc(9999, Path(d) / "state", Path(d) / "tor", pow_defense=True)
            for needle in ("SocksPort 127.0.0.1:9999 IsolateSOCKSAuth", "HiddenServicePort 28333 127.0.0.1:45678",
                           "HiddenServiceVersion 3", "HiddenServicePoWDefensesEnabled 1", "UseBridges 1",
                           "Bridge obfs4 1.2.3.4:443", "ControlPort 0"):
                self.assertIn(needle, text)
            self.assertNotIn("PoWDefenses", m._torrc(9999, Path(d) / "s", Path(d) / "tor", pow_defense=False))

    def test_safe_extract_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            arc = Path(d) / "evil.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                info = tarfile.TarInfo("../escape.txt")
                info.size = 1
                import io
                tf.addfile(info, io.BytesIO(b"x"))
            with self.assertRaises(OSError):
                tor._safe_extract(arc, Path(d) / "out")
            self.assertFalse((Path(d) / "escape.txt").exists())

    async def test_external_socks_fallback(self):
        ft = FakeTor({})
        port = await ft.start()
        try:
            with tempfile.TemporaryDirectory() as d:
                m = tor.TorManager(Path(d), allow_download=False, external_socks=("127.0.0.1", port))
                state = await m.start()
                self.assertEqual(state.socks, ("127.0.0.1", port))
                self.assertIsNone(state.onion)
                self.assertIn("только исходящие", tor.describe(state, 28333))
        finally:
            await ft.stop()

    async def test_no_tor_anywhere_is_not_an_error(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tor, "find_tor_binary", return_value=None), \
                mock.patch.object(tor, "EXTERNAL_SOCKS_PORTS", (1,)):
            state = await tor.TorManager(Path(d), allow_download=False).start()
            self.assertIsNone(state.socks)
            self.assertIn("Нода работает без него", tor.describe(state, 28333))

    async def test_download_failure_is_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tor, "_http_get", side_effect=OSError("нет сети")):
            msgs = []
            self.assertIsNone(tor.download_bundle(Path(d), msgs.append))
            self.assertTrue(any("не удалось скачать" in m for m in msgs))

    async def test_download_rejects_wrong_checksum(self):
        listing = b'<a href="99.0.1/">99.0.1/</a>'
        name = f"tor-expert-bundle-{tor._platform_tag()}-99.0.1.tar.gz"
        sums = (("0" * 64) + "  " + name).encode()

        def fake(url, limit=0, timeout=0):
            if url.endswith("torbrowser/") or url.endswith("torbrowser/"):
                return listing
            if url.endswith("sha256sums-signed-build.txt"):
                return sums
            return b"not the real archive"
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tor, "_http_get", side_effect=fake):
            msgs = []
            self.assertIsNone(tor.download_bundle(Path(d), msgs.append))
            self.assertFalse((Path(d) / "tor-bundle").exists())
            self.assertTrue(any("контрольная сумма" in m for m in msgs))


if __name__ == "__main__":
    unittest.main()
