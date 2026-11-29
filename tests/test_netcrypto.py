import asyncio
import os
from unittest import mock

import netcrypto
import params
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from netcrypto import SecureChannel, SecureChannelError, identity_id
import unittest


class Pair:
    """Два установленных канала через localhost."""

    def __init__(self):
        self.server = None

    async def open(self, key_a=None, key_b=None, expected_id=None, timeout=3.0):
        got = asyncio.get_running_loop().create_future()
        got.add_done_callback(lambda f: f.cancelled() or f.exception())   # не оставляем «неполученных» исключений

        async def on_conn(r, w):
            try:
                result = await SecureChannel.establish(r, w, key_b or Ed25519PrivateKey.generate(),
                                                       initiator=False, timeout=timeout)
            except Exception as e:   # noqa: BLE001
                if not got.done():
                    got.set_exception(e)
            else:
                if not got.done():
                    got.set_result(result)

        self.server = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", port)
        a = await SecureChannel.establish(r, w, key_a or Ed25519PrivateKey.generate(), initiator=True,
                                          expected_id=expected_id, timeout=timeout)
        b = await got
        return a, b

    def close(self):
        if self.server is not None:
            self.server.close()


class NetCryptoTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.pair = Pair()
        self.addCleanup(self.pair.close)

    async def test_roundtrip_both_directions(self):
        a, b = await self.pair.open()
        a.send_frame(b"hello"); await a.drain()
        self.assertEqual(await b.recv(), b"hello")
        b.send_frame(b"x" * 100_000); await b.drain()
        self.assertEqual(await a.recv(), b"x" * 100_000)
        self.assertEqual(a.session_id, b.session_id)
        self.assertEqual(a.peer_id, identity_id(a.peer_pubkey))
        self.assertNotEqual(a.peer_id, b.peer_id)

    async def test_directional_keys_differ(self):
        a, b = await self.pair.open()
        self.assertNotEqual(a._send.key, a._recv.key)
        self.assertEqual(a._send.key, b._recv.key)

    async def test_ciphertext_hides_plaintext(self):
        a, b = await self.pair.open()
        secret = b"SECRET-MARKER-" * 4
        frame = a._send.seal(secret)
        self.assertNotIn(b"SECRET-MARKER", frame)

    async def test_tampered_frame_rejected(self):
        a, b = await self.pair.open()
        frame = bytearray(a._send.seal(b"payload"))
        frame[-1] ^= 1
        a._writer.write(bytes(frame)); await a.drain()
        with self.assertRaises(SecureChannelError):
            await b.recv()

    async def test_tampered_length_rejected(self):
        a, b = await self.pair.open()
        frame = bytearray(a._send.seal(b"payload"))
        frame[0] ^= 1
        a._writer.write(bytes(frame)); await a.drain()
        with self.assertRaises(SecureChannelError):
            await b.recv()

    async def test_replay_rejected(self):
        a, b = await self.pair.open()
        frame = a._send.seal(b"pay me")
        a._writer.write(frame + frame); await a.drain()
        self.assertEqual(await b.recv(), b"pay me")
        with self.assertRaises(SecureChannelError):
            await b.recv()

    async def test_reflection_rejected(self):
        """Кадр, отправленный A, нельзя вернуть самому A: ключи направлений разные."""
        a, b = await self.pair.open()
        frame = a._send.seal(b"echo")
        b._writer.write(frame); await b.drain()      # «отражение»: B шлёт кадр A обратно
        with self.assertRaises(SecureChannelError):
            await a.recv()

    async def test_oversized_frame_rejected_before_reading_body(self):
        a, b = await self.pair.open()
        a.send_frame(b"y" * 5000); await a.drain()
        with self.assertRaises(SecureChannelError):
            await b.recv(limit=1000)

    async def test_pinned_identity_ok_and_mismatch(self):
        key_b = Ed25519PrivateKey.generate()
        from crypto_utils import public_key_to_raw
        good = identity_id(public_key_to_raw(key_b))
        a, _ = await self.pair.open(key_b=key_b, expected_id=good)
        self.assertEqual(a.peer_id, good)
        self.pair.close()
        self.pair = Pair()
        with self.assertRaises(SecureChannelError):
            await self.pair.open(expected_id=bytes(20))

    async def test_self_connection_rejected(self):
        key = Ed25519PrivateKey.generate()
        with self.assertRaises(SecureChannelError):
            await self.pair.open(key_a=key, key_b=key)

    async def test_foreign_magic_rejected(self):
        got = asyncio.get_running_loop().create_future()

        async def on_conn(r, w):
            try:
                await SecureChannel.establish(r, w, Ed25519PrivateKey.generate(), initiator=False, timeout=2)
            except SecureChannelError as e:
                got.set_result(str(e))
            w.close()

        server = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        self.addCleanup(server.close)
        r, w = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        w.write(b"XXXX" + os.urandom(32)); await w.drain()
        self.assertIn("magic", await got)
        w.close()

    async def test_low_order_point_rejected(self):
        got = asyncio.get_running_loop().create_future()

        async def on_conn(r, w):
            try:
                await SecureChannel.establish(r, w, Ed25519PrivateKey.generate(), initiator=False, timeout=2)
            except SecureChannelError as e:
                got.set_result(str(e))
            w.close()

        server = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        self.addCleanup(server.close)
        r, w = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        w.write(params.NETWORK_MAGIC + bytes(32)); await w.drain()   # нулевая точка — малого порядка
        self.assertTrue(await got)
        w.close()

    async def test_handshake_timeout(self):
        async def on_conn(r, w):
            await asyncio.sleep(2)

        server = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        self.addCleanup(server.close)
        r, w = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        with self.assertRaises(SecureChannelError):
            await SecureChannel.establish(r, w, Ed25519PrivateKey.generate(), initiator=True, timeout=0.3)
        w.close()

    async def test_rekey_keeps_channel_working(self):
        with mock.patch.object(netcrypto, "REKEY_FRAMES", 3):
            a, b = await self.pair.open()
            for i in range(10):
                a.send_frame(b"m%d" % i); await a.drain()
                self.assertEqual(await b.recv(), b"m%d" % i)
                b.send_frame(b"r%d" % i); await b.drain()
                self.assertEqual(await a.recv(), b"r%d" % i)
