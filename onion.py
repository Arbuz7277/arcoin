"""Onion-адреса (Tor v3) и SOCKS5-клиент для исходящих соединений через Tor.

* ``is_onion`` проверяет адрес строго: 56 символов base32 + ``.onion``, версия 3, контрольная сумма.
  Мусорные «onion-адреса» от пиров отсекаются здесь, до всякой попытки соединения.
* ``socks5_connect`` — минимальный асинхронный клиент SOCKS5 (без внешних зависимостей). Имя хоста всегда уходит
  прокси как строка (ATYP=3), поэтому DNS-запросов с нашей машины нет: .onion резолвит сам Tor.
  Для каждого соединения используются случайные логин/пароль — Tor кладёт такие соединения в разные цепочки
  (изоляция потоков), и разные пиры не связываются между собой.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import os
import re
import struct

_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
_CHECKSUM_PREFIX = b".onion checksum"


class SocksError(OSError):
    """Прокси отказал или ответил не по протоколу."""


def _checksum(pubkey: bytes) -> bytes:
    return hashlib.sha3_256(_CHECKSUM_PREFIX + pubkey + b"\x03").digest()[:2]


def pubkey_to_onion(pubkey: bytes) -> str:
    if len(pubkey) != 32:
        raise ValueError("ключ onion-службы — 32 байта")
    return base64.b32encode(pubkey + _checksum(pubkey) + b"\x03").decode().lower() + ".onion"


def onion_to_pubkey(host: str) -> bytes:
    if not is_onion(host):
        raise ValueError(f"не onion v3 адрес: {host!r}")
    raw = base64.b32decode(host[:-6].upper())
    return raw[:32]


def is_onion(host: object) -> bool:
    """Верный onion-адрес v3 (с контрольной суммой)? Любой другой вход — False, исключений нет."""
    if not isinstance(host, str) or not _ONION_RE.match(host):
        return False
    raw = base64.b32decode(host[:-6].upper())
    return raw[34] == 3 and raw[32:34] == _checksum(raw[:32])


_REPLY_TEXT = {
    1: "общий сбой SOCKS-сервера", 2: "соединение запрещено правилами прокси", 3: "сеть недоступна",
    4: "хост недоступен", 5: "соединение отклонено", 6: "TTL истёк", 7: "команда не поддерживается",
    8: "тип адреса не поддерживается",
    0xF0: "onion-служба не найдена (дескриптор недоступен)", 0xF1: "onion-служба не отвечает",
    0xF2: "onion-служба не подключилась к точкам встречи", 0xF3: "нужна авторизация onion-службы",
    0xF4: "неверный onion-адрес", 0xF5: "не удалось пройти защиту onion-службы от перегрузки",
    0xF6: "не удалось пройти защиту onion-службы от перегрузки (PoW)",
}


async def _read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    try:
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError as e:
        raise SocksError("прокси закрыл соединение") from e


async def socks5_connect(proxy: tuple[str, int], host: str, port: int, *, timeout: float = 60.0,
                         isolate: bool = True) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Соединение с ``host:port`` через SOCKS5-прокси ``proxy``. Бросает ``SocksError``/``OSError``/``TimeoutError``."""
    if not 0 < port < 65536:
        raise ValueError("порт")

    async def run():
        reader, writer = await asyncio.open_connection(*proxy)
        try:
            writer.write(b"\x05\x02\x00\x02" if isolate else b"\x05\x01\x00")
            ver, method = await _read_exact(reader, 2)
            if ver != 5 or method not in (0, 2):
                raise SocksError("это не SOCKS5-прокси или он требует авторизацию")
            if method == 2:
                cred = os.urandom(8).hex().encode()
                writer.write(b"\x01" + bytes([len(cred)]) + cred + bytes([len(cred)]) + cred)
                _, status = await _read_exact(reader, 2)
                if status != 0:
                    raise SocksError("прокси отклонил логин изоляции потоков")
            try:
                ip = ipaddress.ip_address(host)
                addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
            except ValueError:
                name = host.encode("idna") if not host.isascii() else host.encode("ascii")
                if not 0 < len(name) < 256:
                    raise SocksError("слишком длинное имя хоста") from None
                addr = b"\x03" + bytes([len(name)]) + name
            writer.write(b"\x05\x01\x00" + addr + struct.pack(">H", port))
            ver, rep, _, atyp = await _read_exact(reader, 4)
            if ver != 5:
                raise SocksError("ответ прокси не по протоколу SOCKS5")
            if rep != 0:
                raise SocksError(_REPLY_TEXT.get(rep, f"код ошибки SOCKS {rep}"))
            skip = {1: 4, 4: 16}.get(atyp)
            if skip is None:
                if atyp != 3:
                    raise SocksError("неизвестный тип адреса в ответе прокси")
                skip = (await _read_exact(reader, 1))[0]
            await _read_exact(reader, skip + 2)
            return reader, writer
        except BaseException:
            writer.close()
            raise

    return await asyncio.wait_for(run(), timeout)
