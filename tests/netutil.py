"""Общие помощники для сетевых тестов: лёгкие цепи, сырые пиры, ожидание условий."""

import asyncio
import time
import unittest
from unittest import mock

import consensus
import params
import protocol as pr
from blockchain import Blockchain
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mempool import Mempool
from netcrypto import SecureChannel, SecureChannelError
from node import Node, NodeConfig
from tests.test_blockchain import EASY, GENESIS, NOW, build


def light_chain(n=0):
    chain = Blockchain(GENESIS, time_func=lambda: NOW)
    for _ in range(n):
        chain.add_block(build(chain, chain.tip))
    return chain


async def until(cond, timeout=5.0, step=0.02):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


class RawPeer:
    """Тестовый «злой» пир: говорит с нодой на уровне сообщений, без её защитных правил."""

    live: list = []

    def __init__(self, channel):
        self.ch = channel
        self.version_msg = None
        RawPeer.live.append(self)

    @classmethod
    async def connect(cls, node, *, handshake=True, genesis=None, height=0, nonce=12345, identity=None):
        reader, writer = await asyncio.open_connection("127.0.0.1", node.listen_port)
        ch = await SecureChannel.establish(reader, writer, identity or Ed25519PrivateKey.generate(), initiator=True)
        peer = cls(ch)
        if handshake:
            await peer.handshake(node, genesis=genesis, height=height, nonce=nonce)
        return peer

    async def handshake(self, node, *, genesis=None, height=0, nonce=12345):
        v = pr.Version(params.PROTOCOL_VERSION, 1, int(time.time()), nonce, height, 0,
                       genesis or node.chain.genesis_hash, "/raw/")
        await self.send(pr.VERSION, v.encode())
        await self.recv_until(pr.VERACK)
        await self.send(pr.VERACK)

    async def send(self, command, payload=b""):
        self.ch.send_frame(pr.encode(command, payload))
        await self.ch.drain()

    async def send_raw(self, data: bytes):
        """Отправка байтов сообщения без проверок кодировщика (мусорная команда и т.п.)."""
        self.ch.send_frame(data)
        await self.ch.drain()

    async def recv(self, timeout=3.0):
        data = await asyncio.wait_for(self.ch.recv(), timeout)
        return pr.decode(data)

    async def recv_until(self, command, timeout=3.0):
        end = time.monotonic() + timeout
        while True:
            cmd, payload = await self.recv(max(0.05, end - time.monotonic()))
            if cmd == command:
                return payload

    async def wait_closed(self, timeout=3.0) -> bool:
        end = time.monotonic() + timeout
        try:
            while time.monotonic() < end:
                await self.recv(max(0.05, end - time.monotonic()))
        except (SecureChannelError, asyncio.TimeoutError, ConnectionError):
            return True
        return False


class NetTestCase(unittest.IsolatedAsyncioTestCase):
    """Патчи лёгкой сети + фабрика нод с автоостановкой."""

    async def asyncSetUp(self):
        for p in (
            mock.patch.object(consensus, "POW_LIMIT", EASY),
            mock.patch.object(params, "COINBASE_MATURITY", 3),
            mock.patch.object(params, "RETARGET_INTERVAL", 6),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.nodes = []

    async def make_node(self, n_blocks=0, chain=None, **cfg):
        cfg.setdefault("host", "127.0.0.1")
        cfg.setdefault("port", 0)
        cfg.setdefault("allow_private_addrs", True)
        cfg.setdefault("trickle_interval", 0.05)
        cfg.setdefault("maintenance_interval", 0.1)
        chain = chain or light_chain(n_blocks)
        node = Node(chain, Mempool(chain), NodeConfig(**cfg))
        await node.start()
        self.nodes.append(node)
        return node

    async def asyncTearDown(self):
        for raw in RawPeer.live:
            raw.ch.close()
        RawPeer.live.clear()
        for node in self.nodes:
            await node.stop()
        await asyncio.sleep(0.05)
