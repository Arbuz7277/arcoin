"""Сообщения P2P: кодирование и строгий разбор.

Сообщение внутри шифрованного кадра: ``команда (12 байт, ASCII, дополнена нулями) | полезная нагрузка``.
Контрольной суммы нет: целостность даёт AEAD транспорта (``netcrypto``). Magic сети участвует в рукопожатии.

Любая ошибка разбора — ``ProtocolError`` (наследник ``ValueError``); нода за это наказывает пира.
Лимиты размеров заданы для каждой команды до разбора (``MAX_PAYLOAD``).
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

import params
from block import BlockHeader
from onion import is_onion, onion_to_pubkey, pubkey_to_onion
from serialization import ByteReader, pack_blob

COMMAND_SIZE = 12
MAX_INV = 5000                # элементов в inv/getdata/notfound
MAX_ADDR = 1000
ADDR_ENTRY_MAX = 8 + 1 + 32 + 2      # время + тип сети + самый длинный адрес (onion v3) + порт
NET_IP, NET_ONION3 = 1, 2
MAX_HEADERS = 2000
MAX_LOCATOR = 64
MAX_AGENT = 64
INV_TX, INV_BLOCK = 1, 2

VERSION, VERACK, PING, PONG = "version", "verack", "ping", "pong"
GETADDR, ADDR = "getaddr", "addr"
INV, GETDATA, NOTFOUND = "inv", "getdata", "notfound"
TX, BLOCK = "tx", "block"
GETHEADERS, HEADERS = "getheaders", "headers"

MAX_PAYLOAD = {
    VERSION: 256, VERACK: 0, PING: 8, PONG: 8, GETADDR: 0,
    ADDR: 2 + MAX_ADDR * ADDR_ENTRY_MAX,
    INV: 4 + MAX_INV * 33, GETDATA: 4 + MAX_INV * 33, NOTFOUND: 4 + MAX_INV * 33,
    TX: 200_000, BLOCK: params.MAX_BLOCK_SIZE + 1024,
    GETHEADERS: 1 + MAX_LOCATOR * 32 + 32,
    HEADERS: 2 + MAX_HEADERS * BlockHeader.SIZE,
}
COMMANDS = frozenset(MAX_PAYLOAD)


class ProtocolError(ValueError):
    """Сообщение не соответствует протоколу."""


def encode(command: str, payload: bytes = b"") -> bytes:
    if command not in COMMANDS:
        raise ValueError(f"Неизвестная команда {command!r}")
    if len(payload) > MAX_PAYLOAD[command]:
        raise ValueError(f"Полезная нагрузка {command} больше лимита")
    return command.encode("ascii").ljust(COMMAND_SIZE, b"\x00") + payload


def decode(message: bytes) -> tuple[str, bytes]:
    """Разделяет сообщение на (команда, payload) и проверяет лимит размера для команды."""
    if len(message) < COMMAND_SIZE:
        raise ProtocolError("Сообщение короче поля команды")
    raw = message[:COMMAND_SIZE]
    name = raw.rstrip(b"\x00")
    if b"\x00" in name or not name.isascii():
        raise ProtocolError("Некорректная команда")
    command = name.decode("ascii")
    if command not in COMMANDS:
        raise ProtocolError(f"Неизвестная команда {command!r}")
    payload = message[COMMAND_SIZE:]
    if len(payload) > MAX_PAYLOAD[command]:
        raise ProtocolError(f"{command}: нагрузка {len(payload)} байт больше лимита {MAX_PAYLOAD[command]}")
    return command, payload


def _finish(r: ByteReader, what: str) -> None:
    if not r.at_end:
        raise ProtocolError(f"{what}: лишние данные")


def _wrap(func):
    """Превращает struct.error/ValueError/UnicodeError разбора в ProtocolError."""
    def inner(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ProtocolError:
            raise
        except (ValueError, struct.error, UnicodeError, OverflowError) as e:
            raise ProtocolError(f"{func.__name__}: {e}") from e
    inner.__name__ = func.__name__
    return inner


# ----------------------------------------------------------------------------- version

@dataclass
class Version:
    protocol: int
    services: int
    timestamp: int
    nonce: int
    height: int
    port: int
    genesis: bytes
    agent: str = ""

    def encode(self) -> bytes:
        agent = self.agent.encode("utf-8")[:MAX_AGENT]
        return (struct.pack(">IQQQQH", self.protocol, self.services, self.timestamp, self.nonce, self.height, self.port)
                + self.genesis + pack_blob(agent, ">B"))


@_wrap
def parse_version(payload: bytes) -> Version:
    r = ByteReader(payload)
    protocol, services, ts, nonce, height, port = r.unpack(">IQQQQH")
    genesis = r.read(32)
    agent = r.blob(">B")
    if len(agent) > MAX_AGENT:
        raise ProtocolError("version: слишком длинный agent")
    _finish(r, "version")
    return Version(protocol, services, ts, nonce, height, port, genesis, agent.decode("utf-8"))


# ----------------------------------------------------------------------------- ping/pong

def encode_nonce(nonce: int) -> bytes:
    return struct.pack(">Q", nonce)


@_wrap
def parse_nonce(payload: bytes) -> int:
    if len(payload) != 8:
        raise ProtocolError("ping/pong: ожидалось 8 байт")
    return struct.unpack(">Q", payload)[0]


# ----------------------------------------------------------------------------- addr

@dataclass(frozen=True)
class NetAddr:
    timestamp: int
    host: str
    port: int


def _ip_to_16(host: str) -> bytes:
    ip = ipaddress.ip_address(host)
    return (ipaddress.IPv6Address(f"::ffff:{ip}") if ip.version == 4 else ip).packed


def _ip_from_16(raw: bytes) -> str:
    ip = ipaddress.IPv6Address(raw)
    return str(ip.ipv4_mapped) if ip.ipv4_mapped else str(ip)


def encode_addr(addrs: list[NetAddr]) -> bytes:
    """Запись: время u64 | тип сети u8 | адрес (16 байт IP или 32 байта ключа onion v3) | порт u16."""
    if len(addrs) > MAX_ADDR:
        raise ValueError("Слишком много адресов")
    out = [struct.pack(">H", len(addrs))]
    for a in addrs:
        if is_onion(a.host):
            body = bytes([NET_ONION3]) + onion_to_pubkey(a.host)
        else:
            body = bytes([NET_IP]) + _ip_to_16(a.host)
        out.append(struct.pack(">Q", a.timestamp) + body + struct.pack(">H", a.port))
    return b"".join(out)


@_wrap
def parse_addr(payload: bytes) -> list[NetAddr]:
    r = ByteReader(payload)
    (count,) = r.unpack(">H")
    if count > MAX_ADDR:
        raise ProtocolError("addr: слишком много адресов")
    out = []
    for _ in range(count):
        (ts,) = r.unpack(">Q")
        (net,) = r.unpack(">B")
        if net == NET_IP:
            host = _ip_from_16(r.read(16))
        elif net == NET_ONION3:
            host = pubkey_to_onion(r.read(32))
        else:
            raise ProtocolError("addr: неизвестный тип сети")
        out.append(NetAddr(ts, host, r.unpack(">H")[0]))
    _finish(r, "addr")
    return out


# ----------------------------------------------------------------------------- inv/getdata

def encode_inv(items: list[tuple[int, bytes]]) -> bytes:
    if len(items) > MAX_INV:
        raise ValueError("Слишком много элементов inv")
    return struct.pack(">I", len(items)) + b"".join(struct.pack(">B", t) + h for t, h in items)


@_wrap
def parse_inv(payload: bytes) -> list[tuple[int, bytes]]:
    r = ByteReader(payload)
    (count,) = r.unpack(">I")
    if count > MAX_INV:
        raise ProtocolError("inv: слишком много элементов")
    items = []
    for _ in range(count):
        (kind,) = r.unpack(">B")
        if kind not in (INV_TX, INV_BLOCK):
            raise ProtocolError("inv: неизвестный тип элемента")
        items.append((kind, r.read(32)))
    _finish(r, "inv")
    return items


# ----------------------------------------------------------------------------- headers

def encode_getheaders(locator: list[bytes], stop: bytes = bytes(32)) -> bytes:
    if len(locator) > MAX_LOCATOR:
        raise ValueError("Слишком длинный локатор")
    return struct.pack(">B", len(locator)) + b"".join(locator) + stop


@_wrap
def parse_getheaders(payload: bytes) -> tuple[list[bytes], bytes]:
    r = ByteReader(payload)
    (count,) = r.unpack(">B")
    if count > MAX_LOCATOR:
        raise ProtocolError("getheaders: слишком длинный локатор")
    locator = [r.read(32) for _ in range(count)]
    stop = r.read(32)
    _finish(r, "getheaders")
    return locator, stop


def encode_headers(headers: list[BlockHeader]) -> bytes:
    if len(headers) > MAX_HEADERS:
        raise ValueError("Слишком много заголовков")
    return struct.pack(">H", len(headers)) + b"".join(h.to_bytes() for h in headers)


@_wrap
def parse_headers(payload: bytes) -> list[BlockHeader]:
    r = ByteReader(payload)
    (count,) = r.unpack(">H")
    if count > MAX_HEADERS:
        raise ProtocolError("headers: слишком много заголовков")
    headers = [BlockHeader.from_bytes(r.read(BlockHeader.SIZE)) for _ in range(count)]
    _finish(r, "headers")
    return headers
