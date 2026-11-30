"""P2P-нода (asyncio): шифрованные соединения, рукопожатие, синхронизация заголовками вперёд, ретрансляция.

Потоковая модель. Цепь и mempool не потокобезопасны и содержат дорогие операции (scrypt, подписи), поэтому ВСЁ, что их
трогает, выполняется в одном рабочем потоке через ``Node._call``; цикл событий занят только сетью и не блокируется.

Защита (подробности и обоснования — DECISIONS.md, раздел «Сеть»):

* транспорт: X25519 + ChaCha20-Poly1305, идентичность Ed25519, закрепление ``expected_id`` (``netcrypto``);
* соединения: лимиты входящих/исходящих, на один IP, одновременных рукопожатий; таймаут рукопожатия; пинги и тайм-ауты;
  исходящие — из разных /16-групп (против eclipse); при переполнении входящих новые отклоняются, а не вытесняют старые;
* сообщения: лимиты размера по командам до разбора, ведро сообщений (флуд → очки), ведро байт (притормаживание чтения),
  буфер отправки ограничен (медленный получатель отключается);
* данные: чужие блоки/транзакции/заголовки принимаются только по нашему запросу; заголовки проверяются от дешёвого
  к дорогому (bits, время, PoW), тела блоков запрашиваются только если у цепочки больше работы, чем у нас;
* поведение: очки нарушений, бан по IP на время, сохранение банов; наказывается только то, что нельзя сделать честно;
* адреса: ``AddrManager`` с лимитами на источник/группу, адреса из будущего не принимаются, ретрансляции addr нет;
* время: сетевая поправка часов НЕ применяется (не даёт сдвигать часы ноды большинством пиров).
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import random
import sys
import time
import itertools
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import consensus
import crypto_utils as cu
import netguard
import onion as onionmod
import params
import protocol as pr
from block import Block, InvalidBlock, header_hash
from blockchain import EXTENDED, ORPHAN, REORG, Blockchain
from mempool import Mempool, TxRejected
from netcrypto import MAX_FRAME, SecureChannel, SecureChannelError
from transactions import Transaction
from version import __version__

log = logging.getLogger("arcoin.p2p")

SERVICES = 1
HANDSHAKE_FRAME_LIMIT = 1024
MESSAGE_COST = {pr.BLOCK: 5, pr.HEADERS: 5, pr.GETHEADERS: 5, pr.GETDATA: 3, pr.ADDR: 3}
# Очки нарушений
SCORE_BAN = 100
SCORE_PROTOCOL = 100       # мусор вместо протокола, неверная кодировка
SCORE_INVALID_BLOCK = 100
SCORE_INVALID_TX = 50
SCORE_UNSOLICITED = 20
SCORE_FLOOD = 10
SCORE_NONCONNECTING = 20
SCORE_MISC = 10
# Причины отказа mempool, за которые пир НЕ наказывается (политика у нод своя или состояние устарело).
TX_REJECT_FREE = {"duplicate", "missing_inputs", "low_fee", "immature", "conflict", "future", "dust",
                  "too_large", "pool_full", "too_many_ancestors", "too_many_descendants"}


@dataclass
class NodeConfig:
    host: str = "0.0.0.0"
    port: int = params.DEFAULT_PORT
    listen: bool = True
    datadir: Path | None = None
    seeds: list[tuple[str, int]] = field(default_factory=list)
    max_inbound: int = 40
    max_outbound: int = 8
    max_per_ip: int = 2
    max_pending_handshakes: int = 16
    handshake_timeout: float = 10.0
    ping_interval: float = 60.0
    ping_timeout: float = 30.0
    idle_timeout: float = 600.0
    ban_seconds: float = 24 * 3600
    whitelist: frozenset[str] = frozenset()
    msg_rate: float = 100.0
    msg_burst: float = 300.0
    byte_rate: float = 2_000_000.0
    byte_burst: float = 8_000_000.0
    max_send_buffer: int = 16_000_000
    trickle_interval: float = 1.0
    block_window: int = 16
    max_tx_inflight: int = 100
    block_timeout: float = 120.0
    tx_timeout: float = 60.0
    headers_timeout: float = 30.0
    allow_private_addrs: bool = False
    # --- Tor (v0.10.0). Заполняется при старте из tor.TorManager; сами по себе поля ничего не запускают.
    socks_proxy: tuple[str, int] | None = None     # SOCKS5 Tor: нужен для onion-пиров
    proxy_only: bool = False                       # режим only: ВСЕ исходящие через Tor, прямых нет
    onion_listen_port: int | None = None           # локальный порт для hidden service (0 — любой свободный); None — не слушать
    onion_address: str | None = None               # собственный onion-адрес (рассылается пирам)
    onion_port: int = params.DEFAULT_PORT          # «виртуальный» порт onion-службы
    max_inbound_onion: int = 16                    # из общих max_inbound: onion не должен вытеснить обычных пиров
    proxy_timeout_factor: float = 4.0              # во сколько раз Tor-соединению даём больше времени на рукопожатия
    connect_interval: float = 5.0
    maintenance_interval: float = 5.0
    user_agent: str = f"/arcoin:{__version__}/"


class Peer:
    def __init__(self, node: Node, channel: SecureChannel, inbound: bool, host: str, port: int, *,
                 onion_in: bool = False, via_proxy: bool = False) -> None:
        cfg = node.config
        self.node, self.channel, self.inbound = node, channel, inbound
        self.host, self.port = host, port
        self.onion_in = onion_in            # пришёл через нашу onion-службу (IP неизвестен; host — условная метка)
        self.via_proxy = via_proxy
        self.handshake_timeout = cfg.handshake_timeout * (cfg.proxy_timeout_factor if (onion_in or via_proxy) else 1.0)
        self.id = channel.peer_id
        self.version: pr.Version | None = None
        self.verack = False
        self.ready = asyncio.Event()
        self.closed = False
        self.close_reason = ""
        self.score = 0
        self.height = 0
        self.connected_at = time.monotonic()
        self.last_recv = time.monotonic()
        self.msg_bucket = netguard.TokenBucket(cfg.msg_rate, cfg.msg_burst)
        self.byte_bucket = netguard.TokenBucket(cfg.byte_rate, cfg.byte_burst)
        self.upload_bucket = netguard.TokenBucket(cfg.byte_rate, cfg.byte_burst)
        self.addr_bucket = netguard.TokenBucket(0.1, 1000)
        self.known: OrderedDict[bytes, None] = OrderedDict()
        self.inv_queue: list[tuple[int, bytes]] = []
        self.inflight: dict[tuple[int, bytes], float] = {}
        self.fetch_queue: deque[bytes] = deque()
        self.awaiting_headers: float | None = None
        self.more_headers = False
        self.non_connecting = 0
        self.last_orphan_request = 0.0
        self.ping_nonce: int | None = None
        self.ping_sent = 0.0
        self.rtt: float | None = None
        self.getaddr_served = False
        self.getaddr_sent = False
        self._send_lock = asyncio.Lock()
        self.tasks: list[asyncio.Task] = []

    # ---------------------------------------------------------------- отправка

    def remember(self, h: bytes) -> None:
        self.known[h] = None
        self.known.move_to_end(h)
        while len(self.known) > 20_000:
            self.known.popitem(last=False)

    def send_nowait(self, command: str, payload: bytes = b"") -> None:
        if self.closed:
            return
        if self.channel.write_buffer_size > self.node.config.max_send_buffer:
            self.close("медленный получатель: буфер отправки переполнен")
            return
        try:
            self.channel.send_frame(pr.encode(command, payload))
        except (SecureChannelError, ValueError, OSError) as e:
            self.close(f"ошибка отправки: {e}")

    async def send(self, command: str, payload: bytes = b"") -> None:
        self.send_nowait(command, payload)
        if self.closed:
            return
        async with self._send_lock:
            try:
                await self.channel.drain()
            except (ConnectionError, OSError):
                self.close("соединение оборвано")

    def close(self, reason: str = "") -> None:
        if not self.closed:
            self.closed = True
            self.close_reason = reason
            log.debug("отключаем %s:%s — %s", self.host, self.port, reason)
            self.channel.close()
            current = asyncio.current_task()
            for t in self.tasks:
                if t is not current:
                    t.cancel()

    def misbehaving(self, points: int, reason: str) -> None:
        self.node.misbehaving(self, points, reason)

    def info(self) -> dict[str, Any]:
        return {"id": self.id.hex(), "addr": f"{self.host}:{self.port}", "inbound": self.inbound,
                "height": self.height, "score": self.score, "rtt": self.rtt,
                "bytes_in": self.channel.bytes_in, "bytes_out": self.channel.bytes_out}


class Node:
    def __init__(
        self,
        chain: Blockchain,
        mempool: Mempool | None = None,
        config: NodeConfig | None = None,
        identity: Any = None,
        *,
        time_func: Callable[[], float] = time.time,
    ) -> None:
        self.chain = chain
        self.mempool = mempool if mempool is not None else Mempool(chain)
        self.config = config or NodeConfig()
        self._time = time_func
        datadir = self.config.datadir
        if datadir:
            datadir.mkdir(parents=True, exist_ok=True)
        if identity is None:
            identity = (cu.load_or_create_private_key(datadir / "identity.key") if datadir
                        else cu.Ed25519PrivateKey.generate())
        self.identity = identity
        self.node_id = netcrypto_id(identity)
        self.nonce = random.getrandbits(64)
        self.bans = netguard.BanList(now=time_func, whitelist=self.config.whitelist)
        self.addrman = netguard.AddrManager(allow_private=self.config.allow_private_addrs, now=time_func)
        if datadir:
            self.bans.load(datadir / "bans.json")
            self.addrman.load(datadir / "peers.json")
        self.peers: list[Peer] = []
        self._pending = 0
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="arcoin-chain")
        self._block_requested: dict[bytes, Peer] = {}
        self._tx_requested: dict[bytes, Peer] = {}
        self._recent_rejects: OrderedDict[bytes, None] = OrderedDict()
        self._server: asyncio.base_events.Server | None = None
        self._tasks: list[asyncio.Task] = []
        self._announced_tip = chain.tip_hash
        self._stopping = False
        self.listen_port: int | None = None
        self.onion_port: int | None = None      # локальный порт, куда Tor приносит входящие onion-соединения
        self._onion_server: asyncio.base_events.Server | None = None
        self._onion_seq = itertools.count(1)

    # ---------------------------------------------------------------- жизненный цикл

    async def start(self) -> None:
        if self.config.listen:
            self._server = await asyncio.start_server(self._on_inbound, self.config.host, self.config.port)
            self.listen_port = self._server.sockets[0].getsockname()[1]
        if self.config.onion_listen_port is not None:      # только loopback: сюда ходит один лишь Tor
            self._onion_server = await asyncio.start_server(
                lambda r, w: self._on_inbound(r, w, onion=True), "127.0.0.1", self.config.onion_listen_port)
            self.onion_port = self._onion_server.sockets[0].getsockname()[1]
        self._tasks.append(asyncio.create_task(self._outbound_loop()))
        self._tasks.append(asyncio.create_task(self._maintenance_loop()))
        log.info("нода %s запущена, порт %s", self.node_id.hex(), self.listen_port)

    async def stop(self) -> None:
        self._stopping = True
        if self._server:
            self._server.close()
        if self._onion_server:
            self._onion_server.close()
        for t in self._tasks:
            t.cancel()
        for peer in list(self.peers):
            peer.close("остановка ноды")
        await asyncio.sleep(0)
        self._save_state()
        self._executor.shutdown(wait=True)

    def _save_state(self) -> None:
        d = self.config.datadir
        if d:
            try:
                self.bans.save(d / "bans.json")
                self.addrman.save(d / "peers.json")
            except OSError as e:
                log.warning("не удалось сохранить состояние сети: %s", e)

    async def _call(self, fn: Callable, *args):
        """Выполняет ``fn`` в рабочем потоке цепи (единственном, поэтому без блокировок)."""
        return await asyncio.get_running_loop().run_in_executor(self._executor, fn, *args)

    # ---------------------------------------------------------------- соединения

    @property
    def ready_peers(self) -> list[Peer]:
        return [p for p in self.peers if p.ready.is_set() and not p.closed]

    def _count(self, inbound: bool) -> int:
        return sum(1 for p in self.peers if p.inbound == inbound and not p.closed)

    def set_tor(self, socks: tuple[str, int] | None, onion: str | None) -> None:
        """Tor стал доступен (или пропал): включает onion-пиров и рассылку нашего onion-адреса."""
        self.config.socks_proxy = socks
        self.config.onion_address = onion if socks else None
        if self.config.onion_address:
            for p in self.ready_peers:
                self._announce_self(p)

    def _announce_self(self, peer: Peer) -> None:
        a = self.config.onion_address
        if a and not peer.closed:
            peer.send_nowait(pr.ADDR, pr.encode_addr([pr.NetAddr(int(self._time()), a, self.config.onion_port)]))

    async def _on_inbound(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, *, onion: bool = False) -> None:
        cfg = self.config
        if onion:
            # Tor приходит с 127.0.0.1: бан/лимит «по IP» ударил бы по всем onion-пирам сразу, поэтому
            # у каждого соединения своя метка, а защита — общий лимит слотов onion и баллы нарушений (без бана).
            host, port = f"onion-in-{next(self._onion_seq)}", 0
        else:
            info = writer.get_extra_info("peername")
            host, port = (info[0], info[1]) if info else ("?", 0)
        reason = None
        if not onion and self.bans.is_banned(host):
            reason = "IP забанен"
        elif self._count(True) >= cfg.max_inbound:
            reason = "входящие слоты заняты"
        elif onion and sum(1 for p in self.peers if p.onion_in and not p.closed) >= cfg.max_inbound_onion:
            reason = "onion-слоты заняты"
        elif not onion and sum(1 for p in self.peers if p.inbound and p.host == host) >= cfg.max_per_ip:
            reason = "слишком много соединений с одного IP"
        elif self._pending >= cfg.max_pending_handshakes:
            reason = "слишком много незавершённых рукопожатий"
        if reason:
            log.debug("входящее от %s отклонено: %s", host, reason)
            writer.close()
            return
        self._pending += 1
        try:
            channel = await SecureChannel.establish(reader, writer, self.identity, initiator=False,
                                                    timeout=cfg.handshake_timeout * (cfg.proxy_timeout_factor if onion else 1.0))
        except SecureChannelError as e:
            log.debug("рукопожатие с %s не удалось: %s", host, e)
            writer.close()
            return
        finally:
            self._pending -= 1
        await self._run_peer(Peer(self, channel, True, host, port, onion_in=onion))

    async def connect(self, host: str, port: int, expected_id: bytes | None = None,
                      *, wait_ready: bool = True) -> Peer | None:
        """Исходящее соединение. Возвращает пира (после готовности, если ``wait_ready``) или None."""
        cfg = self.config
        if self._stopping or self.bans.is_banned(host):
            return None
        is_onion = onionmod.is_onion(host)
        use_proxy = cfg.socks_proxy is not None and (is_onion or cfg.proxy_only)
        if (is_onion or cfg.proxy_only) and cfg.socks_proxy is None:
            return None                          # Tor ещё не готов (или не установлен): onion недоступен, прямых соединений в only нет
        if any(p.host == host and p.port == port and not p.closed for p in self.peers):
            return None
        self.addrman.mark_attempt(host, port)
        factor = cfg.proxy_timeout_factor if use_proxy else 1.0
        try:
            if use_proxy:
                reader, writer = await onionmod.socks5_connect(cfg.socks_proxy, host, port, timeout=cfg.handshake_timeout * factor * 2)
            else:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), cfg.handshake_timeout)
            channel = await SecureChannel.establish(reader, writer, self.identity, initiator=True,
                                                    expected_id=expected_id, timeout=cfg.handshake_timeout * factor)
        except (SecureChannelError, OSError, asyncio.TimeoutError) as e:
            log.debug("не удалось подключиться к %s:%s: %s", host, port, e)
            return None
        peer = Peer(self, channel, False, host, port, via_proxy=use_proxy)
        task = asyncio.create_task(self._run_peer(peer))
        self._tasks.append(task)
        task.add_done_callback(lambda t: self._tasks.remove(t) if t in self._tasks else None)
        if wait_ready:
            try:
                await asyncio.wait_for(peer.ready.wait(), peer.handshake_timeout)
            except asyncio.TimeoutError:
                peer.close("рукопожатие протокола не завершено")
                return None
        return peer

    async def _outbound_loop(self) -> None:
        cfg = self.config
        try:
            while True:
                await asyncio.sleep(cfg.connect_interval)
                if self._count(False) >= cfg.max_outbound:
                    continue
                if cfg.proxy_only and cfg.socks_proxy is None:
                    continue                     # режим only: ждём, пока поднимется Tor
                connected = {(p.host, p.port) for p in self.peers if not p.closed}
                for host, port in cfg.seeds:
                    if (host, port) not in connected:
                        await self.connect(host, port)
                groups = {netguard.group_of(p.host) for p in self.peers if not p.inbound and not p.closed}
                info = self.addrman.select(groups, connected, onion_ok=cfg.socks_proxy is not None)
                if info is not None and self._count(False) < cfg.max_outbound:
                    await self.connect(info.host, info.port)
        except asyncio.CancelledError:
            pass

    # ---------------------------------------------------------------- жизнь пира

    async def _run_peer(self, peer: Peer) -> None:
        self.peers.append(peer)
        cfg = self.config
        try:
            peer.tasks = [asyncio.current_task()]  # type: ignore[list-item]
            peer.tasks += [asyncio.create_task(self._keepalive(peer)), asyncio.create_task(self._trickle(peer))]
            await peer.send(pr.VERSION, pr.Version(
                params.PROTOCOL_VERSION, SERVICES, int(self._time()), self.nonce, self.chain.height,
                self.listen_port or 0, self.chain.genesis_hash, cfg.user_agent).encode())
            deadline = time.monotonic() + peer.handshake_timeout
            while not peer.closed:
                ready = peer.ready.is_set()
                timeout = cfg.idle_timeout if ready else max(0.1, deadline - time.monotonic())
                try:
                    data = await asyncio.wait_for(
                        peer.channel.recv(limit=MAX_FRAME if ready else HANDSHAKE_FRAME_LIMIT), timeout)
                except asyncio.TimeoutError:
                    peer.close("таймаут рукопожатия" if not ready else "нет данных от пира")
                    break
                peer.last_recv = time.monotonic()
                await self._throttle(peer, len(data))
                try:
                    command, payload = pr.decode(data)
                except pr.ProtocolError as e:
                    peer.misbehaving(SCORE_PROTOCOL, f"разбор сообщения: {e}")
                    break
                if not peer.msg_bucket.take(MESSAGE_COST.get(command, 1)):
                    peer.misbehaving(SCORE_FLOOD, "флуд сообщениями")
                    if peer.closed:
                        break
                await self._dispatch(peer, command, payload)
        except SecureChannelError as e:
            peer.close(f"ошибка канала: {e}")
        except asyncio.CancelledError:
            peer.close(peer.close_reason or "отменено")
        except Exception:   # noqa: BLE001 — ошибка в обработчике не должна ронять ноду
            log.exception("необработанная ошибка в обработчике пира %s:%s", peer.host, peer.port)
            peer.close("внутренняя ошибка")
        finally:
            await self._on_disconnect(peer)

    async def _throttle(self, peer: Peer, size: int) -> None:
        peer.byte_bucket.drain(size)
        if peer.byte_bucket.tokens < 0:
            await asyncio.sleep(min(2.0, peer.byte_bucket.wait_time(0)))

    async def _on_disconnect(self, peer: Peer) -> None:
        peer.close(peer.close_reason)
        if peer in self.peers:
            self.peers.remove(peer)
        for (kind, h) in list(peer.inflight):
            (self._block_requested if kind == pr.INV_BLOCK else self._tx_requested).pop(h, None)
        had_work = bool(peer.fetch_queue)
        peer.fetch_queue.clear()
        if not peer.inbound and peer.ready.is_set():
            self.addrman.mark_success(peer.host, peer.port)
        if had_work and not self._stopping:       # передаём недокачанное другому пиру
            for other in self.ready_peers:
                if other.height > self.chain.height:
                    await self._request_headers(other)
                    break

    def misbehaving(self, peer: Peer, points: int, reason: str) -> None:
        peer.score += points
        log.info("нарушение пира %s:%s +%s (%s), всего %s", peer.host, peer.port, points, reason, peer.score)
        if peer.score >= SCORE_BAN and peer.onion_in:
            peer.close(f"порог нарушений (onion, IP неизвестен — без бана): {reason}")
        elif peer.score >= SCORE_BAN:
            banned = self.bans.ban(peer.host, self.config.ban_seconds)
            peer.close(f"бан: {reason}" if banned else f"порог нарушений (в белом списке): {reason}")

    async def _keepalive(self, peer: Peer) -> None:
        cfg = self.config
        try:
            await peer.ready.wait()
            while not peer.closed:
                await asyncio.sleep(cfg.ping_interval)
                peer.ping_nonce = random.getrandbits(64)
                peer.ping_sent = time.monotonic()
                await peer.send(pr.PING, pr.encode_nonce(peer.ping_nonce))
                await asyncio.sleep(cfg.ping_timeout)
                if peer.ping_nonce is not None:
                    peer.close("нет pong")
        except asyncio.CancelledError:
            pass

    async def _trickle(self, peer: Peer) -> None:
        """Пачками рассылает накопленные анонсы транзакций (со случайной задержкой — приватность и экономия трафика)."""
        try:
            await peer.ready.wait()
            while not peer.closed:
                await asyncio.sleep(self.config.trickle_interval * random.uniform(0.5, 1.5))
                if peer.inv_queue:
                    batch, peer.inv_queue = peer.inv_queue[: pr.MAX_INV], peer.inv_queue[pr.MAX_INV:]
                    await peer.send(pr.INV, pr.encode_inv(batch))
        except asyncio.CancelledError:
            pass

    async def _maintenance_loop(self) -> None:
        cfg = self.config
        saved = time.monotonic()
        try:
            while True:
                await asyncio.sleep(cfg.maintenance_interval)
                now = time.monotonic()
                for peer in list(self.peers):
                    for key, deadline in list(peer.inflight.items()):
                        if now > deadline:
                            kind, h = key
                            peer.inflight.pop(key, None)
                            (self._block_requested if kind == pr.INV_BLOCK else self._tx_requested).pop(h, None)
                            if kind == pr.INV_BLOCK:
                                peer.close("не прислал запрошенный блок вовремя")
                    if peer.awaiting_headers is not None and now > peer.awaiting_headers:
                        peer.close("не прислал заголовки вовремя")
                self.bans.sweep()
                await self._call(self.mempool.expire)
                if now - saved > 300:
                    self._save_state()
                    saved = now
        except asyncio.CancelledError:
            pass

    # ---------------------------------------------------------------- обработка сообщений

    async def _dispatch(self, peer: Peer, command: str, payload: bytes) -> None:
        if command == pr.VERSION:
            return await self._on_version(peer, payload)
        if command == pr.VERACK:
            if peer.version is None or peer.verack:
                return peer.misbehaving(SCORE_PROTOCOL, "неожиданный verack")
            peer.verack = True
            return await self._maybe_ready(peer)
        if not peer.ready.is_set():
            return peer.misbehaving(SCORE_PROTOCOL, f"{command} до завершения рукопожатия")
        handler = {
            pr.PING: self._on_ping, pr.PONG: self._on_pong, pr.GETADDR: self._on_getaddr, pr.ADDR: self._on_addr,
            pr.INV: self._on_inv, pr.GETDATA: self._on_getdata, pr.NOTFOUND: self._on_notfound,
            pr.TX: self._on_tx, pr.BLOCK: self._on_block,
            pr.GETHEADERS: self._on_getheaders, pr.HEADERS: self._on_headers,
        }[command]
        await handler(peer, payload)

    async def _on_version(self, peer: Peer, payload: bytes) -> None:
        if peer.version is not None:
            return peer.misbehaving(SCORE_PROTOCOL, "повторный version")
        try:
            v = pr.parse_version(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        if v.protocol < params.PROTOCOL_VERSION:
            return peer.close("устаревший протокол")
        if v.genesis != self.chain.genesis_hash:
            return peer.close("другая сеть (генезис не совпал)")
        if v.nonce == self.nonce:
            return peer.close("соединение с самим собой")
        if any(p is not peer and p.id == peer.id and not p.closed for p in self.peers):
            return peer.close("пир с такой идентичностью уже подключён")
        peer.version, peer.height = v, v.height
        await peer.send(pr.VERACK)
        await self._maybe_ready(peer)

    async def _maybe_ready(self, peer: Peer) -> None:
        if peer.version is None or not peer.verack or peer.ready.is_set():
            return
        peer.ready.set()
        self._announce_self(peer)
        if not peer.inbound:
            self.addrman.mark_success(peer.host, peer.port)
            peer.getaddr_sent = True
            await peer.send(pr.GETADDR)
        if not peer.inbound or peer.height > self.chain.height:
            await self._request_headers(peer)

    async def _on_ping(self, peer: Peer, payload: bytes) -> None:
        try:
            nonce = pr.parse_nonce(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        await peer.send(pr.PONG, pr.encode_nonce(nonce))

    async def _on_pong(self, peer: Peer, payload: bytes) -> None:
        try:
            nonce = pr.parse_nonce(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        if peer.ping_nonce is not None and nonce == peer.ping_nonce:
            peer.rtt = time.monotonic() - peer.ping_sent
            peer.ping_nonce = None
        else:
            peer.misbehaving(SCORE_MISC, "pong без ping или с чужим nonce")

    # ---- адреса

    async def _on_getaddr(self, peer: Peer, payload: bytes) -> None:
        if payload:
            return peer.misbehaving(SCORE_PROTOCOL, "getaddr с данными")
        if not peer.inbound or peer.getaddr_served:     # отвечаем один раз и только входящим
            return
        peer.getaddr_served = True
        now = int(self._time())
        addrs = [pr.NetAddr(min(a.last_seen, now), a.host, a.port) for a in self.addrman.sample(pr.MAX_ADDR)]
        if addrs:
            await peer.send(pr.ADDR, pr.encode_addr(addrs))

    async def _on_addr(self, peer: Peer, payload: bytes) -> None:
        try:
            addrs = pr.parse_addr(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        if len(addrs) > 10 and not peer.getaddr_sent:
            return peer.misbehaving(SCORE_UNSOLICITED, "большой addr без запроса")
        source = "onion-in" if peer.onion_in else netguard.group_of(peer.host)   # метки onion-in-N у каждого соединения свои — источник один
        for a in addrs:
            if not peer.addr_bucket.take(1):     # сверх лимита молча отбрасываем (без бана)
                break
            self.addrman.add(a.host, a.port, a.timestamp, source)

    # ---- инвентарь

    def _filter_unknown(self, blocks: list[bytes], txs: list[bytes]) -> tuple[list[bytes], list[bytes]]:
        ub = [h for h in blocks if h not in self.chain and not self.chain.is_orphan(h)]
        ut = [t for t in txs if t not in self.mempool]
        return ub, ut

    @property
    def syncing(self) -> bool:
        return any(p.fetch_queue or p.awaiting_headers is not None for p in self.peers)

    async def _on_inv(self, peer: Peer, payload: bytes) -> None:
        try:
            items = pr.parse_inv(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        blocks, txs = [], []
        for kind, h in items:
            peer.remember(h)
            if kind == pr.INV_BLOCK:
                if h not in self._block_requested:
                    blocks.append(h)
            elif h not in self._tx_requested and h not in self._recent_rejects:
                txs.append(h)
        if self.syncing:
            txs = []           # во время синхронизации транзакции не качаем
        unknown_blocks, unknown_txs = await self._call(self._filter_unknown, blocks, txs)
        want: list[tuple[int, bytes]] = []
        now = time.monotonic()
        n_blocks = sum(1 for k in peer.inflight if k[0] == pr.INV_BLOCK)
        n_txs = len(peer.inflight) - n_blocks
        for h in unknown_blocks:
            if n_blocks >= self.config.block_window:
                break
            peer.inflight[(pr.INV_BLOCK, h)] = now + self.config.block_timeout
            self._block_requested[h] = peer
            want.append((pr.INV_BLOCK, h))
            n_blocks += 1
        for h in unknown_txs:
            if n_txs >= self.config.max_tx_inflight:
                break
            peer.inflight[(pr.INV_TX, h)] = now + self.config.tx_timeout
            self._tx_requested[h] = peer
            want.append((pr.INV_TX, h))
            n_txs += 1
        if want:
            await peer.send(pr.GETDATA, pr.encode_inv(want))

    def _load_for_getdata(self, items: list[tuple[int, bytes]]) -> list[tuple[int, bytes, bytes | None]]:
        out = []
        for kind, h in items:
            if kind == pr.INV_BLOCK:
                # отдаём только блоки активной цепи: боковые ветки — не повод читать диск по запросу любого пира
                block = self.chain.get_block(h) if self.chain.is_in_active_chain(h) else None
                out.append((kind, h, block.to_bytes() if block else None))
            else:
                entry = self.mempool.get(h)
                out.append((kind, h, entry.tx.to_bytes() if entry else None))
        return out

    async def _on_getdata(self, peer: Peer, payload: bytes) -> None:
        try:
            items = pr.parse_inv(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        missing: list[tuple[int, bytes]] = []
        for i in range(0, len(items), 16):                       # порциями, чтобы не держать в памяти сотни блоков
            for kind, h, data in await self._call(self._load_for_getdata, items[i:i + 16]):
                if data is None:
                    missing.append((kind, h))
                    continue
                peer.upload_bucket.drain(len(data))
                if peer.upload_bucket.tokens < 0:
                    await asyncio.sleep(min(2.0, peer.upload_bucket.wait_time(0)))
                await peer.send(pr.BLOCK if kind == pr.INV_BLOCK else pr.TX, data)
                peer.remember(h)
                if peer.closed:
                    return
        if missing:
            await peer.send(pr.NOTFOUND, pr.encode_inv(missing))

    async def _on_notfound(self, peer: Peer, payload: bytes) -> None:
        try:
            items = pr.parse_inv(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        for kind, h in items:
            if peer.inflight.pop((kind, h), None) is not None:
                (self._block_requested if kind == pr.INV_BLOCK else self._tx_requested).pop(h, None)

    # ---- транзакции

    def _add_tx(self, tx: Transaction):
        try:
            return self.mempool.add(tx), None
        except TxRejected as e:
            return None, e

    async def _on_tx(self, peer: Peer, payload: bytes) -> None:
        try:
            tx = Transaction.from_bytes(payload)
            txid = tx.txid
        except Exception as e:   # noqa: BLE001 — любой сбой разбора = некорректная кодировка
            return peer.misbehaving(SCORE_PROTOCOL, f"tx: {e}")
        if peer.inflight.pop((pr.INV_TX, txid), None) is None:
            return peer.misbehaving(SCORE_UNSOLICITED, "tx без запроса")
        self._tx_requested.pop(txid, None)
        peer.remember(txid)
        entry, err = await self._call(self._add_tx, tx)
        if err is not None:
            self._recent_rejects[txid] = None
            while len(self._recent_rejects) > 5000:
                self._recent_rejects.popitem(last=False)
            if err.code not in TX_REJECT_FREE:
                peer.misbehaving(SCORE_INVALID_TX, f"некорректная транзакция ({err.code})")
            return
        self.relay_tx(txid, exclude=peer)

    def relay_tx(self, txid: bytes, exclude: Peer | None = None) -> None:
        for p in self.ready_peers:
            if p is not exclude and txid not in p.known:
                p.remember(txid)
                p.inv_queue.append((pr.INV_TX, txid))

    async def submit_tx(self, tx: Transaction):
        """Локальная отправка транзакции (кошелёк/RPC): в mempool и всем пирам."""
        entry, err = await self._call(self._add_tx, tx)
        if err is not None:
            raise err
        self.relay_tx(entry.txid)
        return entry

    # ---- блоки и заголовки

    async def _request_headers(self, peer: Peer) -> None:
        if peer.awaiting_headers is not None or peer.closed:
            return
        locator = await self._call(self.chain.locator)
        peer.awaiting_headers = time.monotonic() + self.config.headers_timeout
        await peer.send(pr.GETHEADERS, pr.encode_getheaders(locator))

    async def _on_getheaders(self, peer: Peer, payload: bytes) -> None:
        try:
            locator, stop = pr.parse_getheaders(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        headers = await self._call(self.chain.headers_after, locator, stop, pr.MAX_HEADERS)
        await peer.send(pr.HEADERS, pr.encode_headers(headers))

    async def _on_headers(self, peer: Peer, payload: bytes) -> None:
        if peer.awaiting_headers is None:
            return peer.misbehaving(SCORE_UNSOLICITED, "headers без запроса")
        peer.awaiting_headers = None
        try:
            headers = pr.parse_headers(payload)
        except pr.ProtocolError as e:
            return peer.misbehaving(SCORE_PROTOCOL, str(e))
        peer.more_headers = False
        if not headers:
            return
        try:
            hashes, work = await self._call(self.chain.validate_headers, headers)
        except KeyError:
            peer.non_connecting += 1
            return peer.misbehaving(SCORE_NONCONNECTING, "заголовки не подключаются к известной цепи")
        except consensus.FutureBlock:
            return                                  # зависит от часов: не наказываем
        except InvalidBlock as e:
            return peer.misbehaving(SCORE_PROTOCOL, f"некорректные заголовки: {e}")
        for h in hashes:
            peer.remember(h)
        if work <= self.chain.chain_work:
            return                                  # у цепочки пира не больше работы — тела блоков не нужны
        unknown, _ = await self._call(self._filter_unknown, hashes, [])
        peer.fetch_queue.extend(h for h in unknown if h not in self._block_requested)
        peer.more_headers = len(headers) >= pr.MAX_HEADERS
        await self._pump_blocks(peer)

    async def _pump_blocks(self, peer: Peer) -> None:
        cfg = self.config
        want: list[tuple[int, bytes]] = []
        n_blocks = sum(1 for k in peer.inflight if k[0] == pr.INV_BLOCK)
        now = time.monotonic()
        while peer.fetch_queue and n_blocks < cfg.block_window:
            h = peer.fetch_queue.popleft()
            if h in self._block_requested:
                continue
            peer.inflight[(pr.INV_BLOCK, h)] = now + cfg.block_timeout
            self._block_requested[h] = peer
            want.append((pr.INV_BLOCK, h))
            n_blocks += 1
        if want:
            await peer.send(pr.GETDATA, pr.encode_inv(want))
        elif not peer.fetch_queue and n_blocks == 0 and peer.more_headers:
            peer.more_headers = False
            await self._request_headers(peer)

    def _process_block(self, payload: bytes):
        try:
            block = Block.from_bytes(payload)
        except ValueError as e:
            return "malformed", None, str(e)
        try:
            result = self.chain.add_block(block)
        except consensus.FutureBlock as e:
            return "future", block.hash, str(e)
        except InvalidBlock as e:
            return "invalid", block.hash, str(e)
        return "ok", block.hash, result

    async def _on_block(self, peer: Peer, payload: bytes) -> None:
        if len(payload) < 84:
            return peer.misbehaving(SCORE_PROTOCOL, "block: слишком короткий")
        block_hash = header_hash(payload[:84])           # дёшево (double SHA-256 по 84 байтам), до разбора тела
        if peer.inflight.pop((pr.INV_BLOCK, block_hash), None) is None:
            return peer.misbehaving(SCORE_UNSOLICITED, "block без запроса")
        self._block_requested.pop(block_hash, None)
        kind, h, result = await self._call(self._process_block, payload)
        if kind == "malformed":
            return peer.misbehaving(SCORE_PROTOCOL, f"block: {result}")
        if kind == "invalid":
            return peer.misbehaving(SCORE_INVALID_BLOCK, f"недействительный блок: {result}")
        if kind == "future":
            return
        peer.remember(h)
        if result.status in (EXTENDED, REORG) or result.connected_orphans:
            await self._announce_tip()
        elif result.status == ORPHAN:
            now = time.monotonic()
            if now - peer.last_orphan_request > 10:          # не чаще раза в 10 с на пира
                peer.last_orphan_request = now
                await self._request_headers(peer)
        await self._pump_blocks(peer)

    async def _announce_tip(self) -> None:
        tip = self.chain.tip_hash
        if tip == self._announced_tip:
            return
        self._announced_tip = tip
        for p in self.ready_peers:
            if tip not in p.known:
                p.remember(tip)
                await p.send(pr.INV, pr.encode_inv([(pr.INV_BLOCK, tip)]))

    async def submit_block(self, block: Block):
        """Локальная отправка добытого блока: в цепь и всем пирам. ``InvalidBlock`` пробрасывается."""
        result = await self._call(self.chain.add_block, block)
        await self._announce_tip()
        return result

    def stats(self) -> dict[str, Any]:
        return {"node_id": self.node_id.hex(), "height": self.chain.height, "peers": [p.info() for p in self.peers],
                "bans": len(self.bans), "known_addrs": len(self.addrman), "mempool": len(self.mempool),
                "tor": {"socks": self.config.socks_proxy, "onion": self.config.onion_address, "only": self.config.proxy_only}}


def netcrypto_id(identity: Any) -> bytes:
    from netcrypto import identity_id
    return identity_id(cu.public_key_to_raw(identity))


# ------------------------------------------------------------------------------------------ CLI

def _parse_peer(text: str) -> tuple[str, int, bytes | None]:
    """``host:port`` или ``host:port@id_hex`` (закрепление идентичности)."""
    addr, _, ident = text.partition("@")
    host, _, port = addr.rpartition(":")
    return host, int(port), bytes.fromhex(ident) if ident else None


def _parse_hostport(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    return host or "127.0.0.1", int(port)


def _wallet_choice(args: argparse.Namespace) -> str:
    """Нет файла кошелька: создать новый или восстановить по фразе. Без терминала — по флагу/переменной."""
    if args.restore or os.environ.get("ARCOIN_WALLET_PHRASE"):
        return "restore"
    if not sys.stdin.isatty():
        return "create"
    print("Кошелька в этой папке ещё нет.\n  1 — создать новый (покажу 24 слова, их надо записать)\n"
          "  2 — восстановить по своим 24 словам (на новом компьютере, после переустановки)")
    while True:
        answer = input("Выберите 1 или 2: ").strip()
        if answer in ("1", "2"):
            return "create" if answer == "1" else "restore"


async def _run_tor(node: Node, mgr, args: argparse.Namespace, deferred: list) -> None:
    """Фоновый запуск Tor: нода работает сразу, onion-возможности включаются, когда Tor готов."""
    from tor import describe
    try:
        state = await mgr.start()
        node.set_tor(state.socks, state.onion)
        print(describe(state, args.port), flush=True)
        if args.tor == "only" and state.socks is None:
            print("Режим only: без Tor нода не подключается никуда. Установите Tor или запустите с --tor auto.", flush=True)
        for host, port, ident in deferred:
            node.addrman.add(host, port, int(time.time()), "local")     # дальше повторяет _outbound_loop
            await node.connect(host, port, ident, wait_ready=False)
    except asyncio.CancelledError:
        raise


async def _post_restore_scan(node: Node, wallet) -> None:
    """После восстановления по фразе: дождаться синхронизации, найти адреса с монетами дальше выданных, заблокировать."""
    try:
        for _ in range(240):                      # до часа (кошелёк и так заблокируется по таймеру)
            await asyncio.sleep(15)
            if wallet.is_locked:
                return
            peers = node.ready_peers
            if peers and not node.syncing and node.chain.height >= max(p.height for p in peers):
                added = await node._call(lambda: wallet.scan_chain(node.chain))
                print(f"Кошелёк: проверка адресов завершена, найдено новых адресов с монетами: {added}", flush=True)
                break
        else:
            print("Кошелёк: синхронизация не завершилась за час; позже выполните `rescan` в консоли.", flush=True)
    except Exception as e:      # noqa: BLE001
        log.warning("досканирование кошелька не удалось: %s", e)
    finally:
        if not wallet.is_locked:
            await node._call(wallet.lock)


async def _amain(args: argparse.Namespace) -> None:
    datadir = Path(args.datadir)
    datadir.mkdir(parents=True, exist_ok=True)
    from rpc import RpcServer, make_cookie
    from wallet import Wallet, WalletError, ask_password, secure_file_permissions
    if os.name == "posix":
        os.chmod(datadir, 0o700)     # данные ноды (кошелёк, ключ идентичности, токен RPC) — только владельцу
    wallet = None
    restored = False
    if not args.no_wallet:
        wpath = datadir / "wallet.json"
        if secure_file_permissions(wpath):
            print("предупреждение: права wallet.json были шире 600 — исправлены")
        try:
            if wpath.exists():
                if args.restore:
                    raise WalletError(f"{wpath} уже существует: восстановление его не перезапишет. "
                                      "Переименуйте/уберите файл (или укажите другой --datadir) и повторите")
                wallet = Wallet.load(wpath, ask_password())
            else:
                choice = _wallet_choice(args)
                if choice == "restore":
                    from wallet import ask_phrase_retry
                    print("Восстановление кошелька по сид-фразе. Ту же фразу можно вводить на любом компьютере.")
                    phrase = ask_phrase_retry()
                    print("Теперь придумайте пароль для файла кошелька на ЭТОМ компьютере (он не обязан совпадать со старым).")
                    wallet = Wallet.restore(wpath, phrase, ask_password(confirm=True))
                    restored = True
                    print(f"Кошелёк восстановлен. Адресов: {len(wallet.addresses)}; первый: {wallet.addresses[0]}")
                    print("Баланс появится после синхронизации цепи; адреса дальше сотого нода найдёт сама.")
                else:
                    wallet, phrase = Wallet.create(wpath, ask_password(confirm=True))
                    print("Создан кошелёк. ЗАПИШИТЕ фразу и храните офлайн (показывается один раз):\n\n  " + phrase + "\n")
                    print("Первый адрес:", wallet.addresses[0])
        except WalletError as e:
            raise SystemExit(f"кошелёк: {e}")
        if restored:
            wallet.set_unlock_timeout(3600)     # пока цепь не синхронизирована, нода сама досканирует адреса, потом заблокирует
        elif args.unlock:
            wallet.set_unlock_timeout(args.unlock)    # временная разблокировка после старта
        else:
            wallet.lock()      # ключи в памяти не держим: разблокировка — командой unlock в консоли / walletpassphrase
            print("кошелёк заблокирован: для отправки и новых адресов — `python console.py` → unlock")
    chain = Blockchain(storage=datadir / "chain.db")
    cfg = NodeConfig(host=args.host, port=args.port, listen=not args.no_listen, datadir=datadir,
                     allow_private_addrs=args.allow_private,
                     whitelist=frozenset(args.whitelist or ()), onion_port=args.port)
    if args.tor != "off":
        cfg.onion_listen_port = 0                 # локальный порт для onion-службы (любой свободный)
    if args.tor == "only":
        cfg.proxy_only = True                     # все исходящие — через Tor
        cfg.listen = False                        # прямой порт не открываем: IP не раскрывается
    node = Node(chain, Mempool(chain), cfg)
    await node.start()
    peers_now, peers_after_tor = [], []
    for text in args.connect or ():
        host, port, ident = _parse_peer(text)
        (peers_after_tor if args.tor == "only" or onionmod.is_onion(host) else peers_now).append((host, port, ident))
    for host, port, ident in peers_now:
        await node.connect(host, port, ident, wait_ready=False)
    tor_mgr = None
    tor_task = None
    if args.tor != "off":
        from tor import TorManager
        tor_mgr = TorManager(datadir, hs_local_port=node.onion_port, hs_port=args.port,
                             allow_download=not args.no_tor_download,
                             external_socks=_parse_hostport(args.tor_socks) if args.tor_socks else None,
                             bridges=tuple(args.tor_bridge or ()), auto_bridges=not args.no_auto_bridges,
                             progress=lambda m: print(m, flush=True))
        tor_task = asyncio.create_task(_run_tor(node, tor_mgr, args, peers_after_tor))
    elif peers_after_tor:
        print("предупреждение: onion-адреса в --connect пропущены, т.к. Tor выключен (--tor off)")
    if wallet is not None and restored:
        asyncio.create_task(_post_restore_scan(node, wallet))

    stop_event = asyncio.Event()
    cookie = datadir / "rpc.cookie"
    rpc = RpcServer(node, wallet, make_cookie(cookie), host=args.rpc_host, port=args.rpc_port,
                    stop_event=stop_event, cookie_path=cookie)
    await rpc.start()
    print(f"RPC на {args.rpc_host}:{rpc.port}, токен — {datadir / 'rpc.cookie'}")
    if args.mine:
        print("майнинг на адрес", await rpc.rpc_startmining(args.mine if args.mine != "wallet" else None))
    try:
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), 30)
            except asyncio.TimeoutError:
                s = node.stats()
                print(f"высота {s['height']}, пиров {len(s['peers'])}, mempool {s['mempool']}, адресов {s['known_addrs']}")
    finally:
        if tor_task:
            tor_task.cancel()
        await rpc.stop()
        await node.stop()
        if tor_mgr:
            await tor_mgr.stop()
        chain.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Arcoin: P2P-нода")
    ap.add_argument("--datadir", default="arcoin-data")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=params.DEFAULT_PORT)
    ap.add_argument("--no-listen", action="store_true")
    ap.add_argument("--connect", action="append", metavar="HOST:PORT[@ID]")
    ap.add_argument("--allow-private", action="store_true", help="принимать приватные адреса (локальные сети/тесты)")
    ap.add_argument("--whitelist", action="append", help="IP, которые не банятся")
    ap.add_argument("--rpc-host", default="127.0.0.1", help="адрес RPC (по умолчанию только localhost)")
    ap.add_argument("--rpc-port", type=int, default=params.DEFAULT_PORT - 1)
    ap.add_argument("--no-wallet", action="store_true", help="без кошелька (пароль не нужен; --mine wallet недоступен)")
    ap.add_argument("--unlock", type=int, metavar="СЕК", help="оставить кошелёк разблокированным на СЕК секунд после старта (по умолчанию заблокирован)")
    ap.add_argument("--restore", action="store_true", help="восстановить кошелёк по 24 словам (если wallet.json ещё нет)")
    ap.add_argument("--tor", choices=["auto", "only", "off"], default="auto",
                    help="auto (по умолчанию): нода сама находит/скачивает/запускает Tor, получает onion-адрес и умеет ходить к onion-нодам; "
                         "only: ВСЕ соединения через Tor, прямой порт не открывается, IP не раскрывается; off: без Tor")
    ap.add_argument("--no-tor-download", action="store_true", help="не скачивать Tor автоматически (использовать только найденный в системе)")
    ap.add_argument("--tor-socks", metavar="HOST:PORT", help="использовать уже запущенный Tor по этому SOCKS-адресу (своего onion-адреса не будет)")
    ap.add_argument("--no-auto-bridges", action="store_true",
                    help="не пробовать автоматически мосты из комплекта Tor, если Tor не подключается напрямую")
    ap.add_argument("--tor-bridge", action="append", metavar="СТРОКА", help="мост Tor (obfs4 и т.п.) для сетей, где Tor заблокирован; можно несколько раз")
    ap.add_argument("--mine", metavar="АДРЕС|wallet", help="майнить сразу: на адрес или на первый адрес кошелька")
    args = ap.parse_args()
    logging.basicConfig(level=os.environ.get("ARCOIN_LOG", "INFO"), format="%(asctime)s %(name)s %(message)s")
    try:
        asyncio.run(_amain(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
