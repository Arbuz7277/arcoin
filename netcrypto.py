"""Шифрованный транспорт P2P: обмен ключами X25519, ChaCha20-Poly1305, идентичность узла Ed25519.

Рукопожатие (открытый текст, по 36 байт в каждую сторону)::

    magic(4) | эфемерный публичный ключ X25519 (32)

Из общего секрета и транскрипта выводятся (HKDF-SHA256) отдельные ключи для каждого направления и
``session_id``. Первым зашифрованным кадром каждая сторона шлёт ``AUTH``: публичный ключ идентичности Ed25519
и подпись над ``session_id`` + роль. Так узел получает постоянный ``peer_id`` (его можно закрепить:
``expected_id``), а подмена или отражение чужого AUTH невозможны (роль и сессия входят в подпись).

Кадр::

    AEAD(длина u32) 4+16 байт | AEAD(данные) длина+16 байт

Для заголовка и данных используются разные nonce одного ключа (2·n и 2·n+1), ни один nonce не повторяется.
Раз в ``REKEY_FRAMES`` кадров ключ направления заменяется на HKDF от прежнего (без обмена сообщениями).

Что защищено: подслушивание, подмена и воспроизведение кадров (счётчик nonce), отражение (ключи по направлениям),
межсетевые подключения (magic в транскрипте). Что НЕ защищено без закрепления ``expected_id``: активный MITM при первом
знакомстве (как в BIP-324 — шифрование оппортунистическое, подлинность даёт закрепление идентичности).
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import crypto_utils as cu
import params

HELLO_SIZE = 4 + 32
TAG = 16
LEN_FRAME = 4 + TAG
MAX_FRAME = 2_200_000            # байт полезных данных в кадре (блок ≤ 1 МБ + служебное)
HANDSHAKE_FRAME_LIMIT = 256      # AUTH короткий: до его проверки больше не читаем
REKEY_FRAMES = 1 << 20
AUTH_LABEL = b"arcoin-auth-v1"
INITIATOR, RESPONDER = b"I", b"R"


class SecureChannelError(Exception):
    """Ошибка транспорта: рукопожатие, расшифровка, лимит кадра. Соединение надо закрывать."""


@dataclass
class _Direction:
    key: bytes
    counter: int = 0

    def __post_init__(self) -> None:
        self._aead = ChaCha20Poly1305(self.key)

    def _nonce(self, n: int) -> bytes:
        return b"\x00\x00\x00\x00" + struct.pack("<Q", n)

    def _rekey_if_needed(self) -> None:
        if self.counter >= REKEY_FRAMES:
            self.key = HKDF(hashes.SHA256(), 32, b"", b"arcoin/rekey").derive(self.key)
            self._aead = ChaCha20Poly1305(self.key)
            self.counter = 0

    def seal(self, data: bytes) -> bytes:
        self._rekey_if_needed()
        head = self._aead.encrypt(self._nonce(2 * self.counter), struct.pack(">I", len(data)), None)
        body = self._aead.encrypt(self._nonce(2 * self.counter + 1), data, None)
        self.counter += 1
        return head + body

    def open_length(self, head: bytes) -> int:
        self._rekey_if_needed()
        try:
            return struct.unpack(">I", self._aead.decrypt(self._nonce(2 * self.counter), head, None))[0]
        except InvalidTag as e:
            raise SecureChannelError("Кадр не прошёл проверку подлинности (заголовок)") from e

    def open_body(self, body: bytes) -> bytes:
        try:
            data = self._aead.decrypt(self._nonce(2 * self.counter + 1), body, None)
        except InvalidTag as e:
            raise SecureChannelError("Кадр не прошёл проверку подлинности (данные)") from e
        self.counter += 1
        return data


def _derive(shared: bytes, initiator_pub: bytes, responder_pub: bytes) -> tuple[bytes, bytes, bytes]:
    transcript = hashlib.sha256(params.NETWORK_MAGIC + initiator_pub + responder_pub).digest()
    okm = HKDF(hashes.SHA256(), 96, transcript, b"arcoin/v1 keys").derive(shared)
    return okm[:32], okm[32:64], okm[64:]      # инициатор->ответчик, ответчик->инициатор, session_id


class SecureChannel:
    """Установленный шифрованный канал поверх asyncio-потоков."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 send: _Direction, recv: _Direction, session_id: bytes, peer_pubkey: bytes) -> None:
        self._reader, self._writer = reader, writer
        self._send, self._recv = send, recv
        self.session_id = session_id
        self.peer_pubkey = peer_pubkey
        self.peer_id = identity_id(peer_pubkey)
        self.bytes_in = 0
        self.bytes_out = 0

    # ---------------------------------------------------------------- установка

    @classmethod
    async def establish(
        cls,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        identity: Ed25519PrivateKey,
        *,
        initiator: bool,
        expected_id: bytes | None = None,
        timeout: float = 10.0,
    ) -> SecureChannel:
        """Полное рукопожатие. Бросает ``SecureChannelError`` (в т.ч. по таймауту) — соединение закрывает вызывающий."""
        try:
            return await asyncio.wait_for(
                cls._establish(reader, writer, identity, initiator, expected_id), timeout
            )
        except asyncio.TimeoutError as e:
            raise SecureChannelError("Таймаут рукопожатия") from e
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as e:
            raise SecureChannelError(f"Соединение оборвано при рукопожатии: {e}") from e

    @classmethod
    async def _establish(cls, reader, writer, identity, initiator, expected_id) -> SecureChannel:
        eph = X25519PrivateKey.generate()
        my_pub = eph.public_key().public_bytes_raw()
        hello = params.NETWORK_MAGIC + my_pub
        if initiator:                       # инициатор говорит первым; ответчик сначала проверяет magic
            writer.write(hello)
            await writer.drain()
            their = await reader.readexactly(HELLO_SIZE)
        else:
            their = await reader.readexactly(HELLO_SIZE)
            if their[:4] != params.NETWORK_MAGIC:
                raise SecureChannelError("Чужая сеть (magic не совпал)")
            writer.write(hello)
            await writer.drain()
        if their[:4] != params.NETWORK_MAGIC:
            raise SecureChannelError("Чужая сеть (magic не совпал)")
        their_pub = their[4:]
        try:
            shared = eph.exchange(X25519PublicKey.from_public_bytes(their_pub))
        except ValueError as e:
            raise SecureChannelError("Некорректный эфемерный ключ") from e
        if shared == bytes(32):
            raise SecureChannelError("Нулевой общий секрет (ключ малого порядка)")
        i_pub, r_pub = (my_pub, their_pub) if initiator else (their_pub, my_pub)
        k_ir, k_ri, session_id = _derive(shared, i_pub, r_pub)
        send, recv = (_Direction(k_ir), _Direction(k_ri)) if initiator else (_Direction(k_ri), _Direction(k_ir))

        # AUTH: идентичность + подпись над сессией и ролью
        my_role = INITIATOR if initiator else RESPONDER
        their_role = RESPONDER if initiator else INITIATOR
        my_id_pub = cu.public_key_to_raw(identity)
        auth = my_id_pub + identity.sign(AUTH_LABEL + my_role + session_id)
        writer.write(send.seal(auth))
        await writer.drain()
        channel = cls(reader, writer, send, recv, session_id, b"")
        data = await channel.recv(limit=HANDSHAKE_FRAME_LIMIT)
        if len(data) != 32 + 64:
            raise SecureChannelError("Некорректный AUTH")
        peer_pub, sig = data[:32], data[32:]
        if not cu.verify(peer_pub, AUTH_LABEL + their_role + session_id, sig):
            raise SecureChannelError("Подпись AUTH неверна")
        if peer_pub == my_id_pub:
            raise SecureChannelError("Соединение с самим собой")
        if expected_id is not None and identity_id(peer_pub) != expected_id:
            raise SecureChannelError("Идентичность пира не совпала с закреплённой")
        channel.peer_pubkey = peer_pub
        channel.peer_id = identity_id(peer_pub)
        return channel

    # ---------------------------------------------------------------- обмен

    def send_frame(self, data: bytes) -> None:
        """Шифрует и ставит в буфер записи (синхронно — порядок nonce совпадает с порядком записи)."""
        if len(data) > MAX_FRAME:
            raise SecureChannelError("Слишком большой кадр для отправки")
        frame = self._send.seal(data)
        self.bytes_out += len(frame)
        self._writer.write(frame)

    @property
    def write_buffer_size(self) -> int:
        transport = self._writer.transport
        return transport.get_write_buffer_size() if transport is not None else 0

    async def drain(self) -> None:
        await self._writer.drain()

    async def recv(self, *, limit: int = MAX_FRAME, body_timeout: float = 120.0) -> bytes:
        """Читает один кадр. Длина проверяется до выделения памяти под данные."""
        try:
            head = await self._reader.readexactly(LEN_FRAME)
            length = self._recv.open_length(head)
            if length > limit:
                raise SecureChannelError(f"Кадр {length} байт больше лимита {limit}")
            body = await asyncio.wait_for(self._reader.readexactly(length + TAG), body_timeout)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as e:
            raise SecureChannelError("Соединение закрыто") from e
        except asyncio.TimeoutError as e:
            raise SecureChannelError("Таймаут чтения тела кадра") from e
        self.bytes_in += LEN_FRAME + length + TAG
        return self._recv.open_body(body)

    def close(self) -> None:
        try:
            self._writer.close()
        except Exception:   # noqa: BLE001 — закрытие не должно ронять вызывающего
            pass

    def peername(self) -> tuple[str, int]:
        info = self._writer.get_extra_info("peername")
        return (info[0], info[1]) if info else ("?", 0)


def identity_id(pubkey: bytes) -> bytes:
    """Идентификатор узла: первые 20 байт SHA-256 от публичного ключа идентичности."""
    return hashlib.sha256(pubkey).digest()[:20]
