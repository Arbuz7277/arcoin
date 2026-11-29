"""Блоки: заголовок, сериализация, проверка структуры, coinbase-помощники.

Формат заголовка (84 байта, big-endian)::

    version u32 | prev_hash 32 | merkle_root 32 | timestamp u64 | bits u32 | nonce u32

Формат coinbase-payload::

    height u64 | extra_nonce u64 | произвольное сообщение

``extra_nonce`` нужен майнеру: когда перебран весь 32-битный ``nonce``, он меняет
``extra_nonce`` (а значит, txid coinbase и корень Меркла) и перебирает ``nonce`` заново.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from typing import ClassVar

import crypto_utils as cu
import params
from merkle import merkle_root
from serialization import ByteReader, pack_blob
from transactions import Transaction, TransactionError

HASH_SIZE = 32
UINT32_MAX = 0xFFFFFFFF
COINBASE_PREFIX_SIZE = 16  # height (8) + extra_nonce (8)


class BlockError(Exception):
    """Базовая ошибка модуля блоков."""


class InvalidBlock(BlockError):
    """Блок некорректен."""


def header_hash(data: bytes) -> bytes:
    """Идентификатор блока (id) — double SHA-256 заголовка. Быстрый: по нему идёт индексация, поиск, дедупликация, P2P.

    С v0.8.0 id НЕ совпадает с PoW-хешем (``pow_hash``): scrypt нужен только для доказательства работы.
    """
    return cu.double_sha256(data)


def pow_hash(data: bytes) -> bytes:
    """Хеш для Proof-of-Work — scrypt (дорогой, ~0.3 мс). Единственное место, где выбрана PoW-функция.

    Считайте его только после всех дешёвых проверок; ``BlockHeader.pow_hash`` не кэшируется.
    """
    return cu.scrypt(data, params.SCRYPT_N, params.SCRYPT_R, params.SCRYPT_P)


@dataclass
class BlockHeader:
    prev_hash: bytes
    merkle_root: bytes
    timestamp: int
    bits: int
    nonce: int = 0
    version: int = params.BLOCK_VERSION

    _FORMAT: ClassVar[str] = ">I32s32sQII"
    SIZE: ClassVar[int] = struct.calcsize(_FORMAT)

    def __post_init__(self) -> None:
        for name in ("prev_hash", "merkle_root"):
            value = getattr(self, name)
            if not isinstance(value, bytes) or len(value) != HASH_SIZE:
                raise ValueError(f"{name} должен быть {HASH_SIZE} байтами")
        if not 0 <= self.timestamp < 2**64:
            raise ValueError("timestamp вне диапазона uint64")
        for name in ("bits", "nonce", "version"):
            if not 0 <= getattr(self, name) <= UINT32_MAX:
                raise ValueError(f"{name} вне диапазона uint32")

    def to_bytes(self) -> bytes:
        return struct.pack(
            self._FORMAT,
            self.version, self.prev_hash, self.merkle_root,
            self.timestamp, self.bits, self.nonce,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> BlockHeader:
        if len(data) != cls.SIZE:
            raise ValueError(f"Заголовок должен быть {cls.SIZE} байт")
        version, prev_hash, root, timestamp, bits, nonce = struct.unpack(cls._FORMAT, data)
        return cls(prev_hash, root, timestamp, bits, nonce, version)

    @property
    def hash(self) -> bytes:
        """Идентификатор блока (double SHA-256, быстро)."""
        return header_hash(self.to_bytes())

    @property
    def pow_hash(self) -> bytes:
        """PoW-хеш (scrypt, дорого, не кэшируется)."""
        return pow_hash(self.to_bytes())

    @property
    def hash_hex(self) -> str:
        return self.hash.hex()


def make_coinbase(
    address: str,
    amount: int,
    height: int,
    *,
    extra_nonce: int = 0,
    message: bytes = b"",
    timestamp: int | None = None,
) -> Transaction:
    """Coinbase-транзакция в формате блока (height | extra_nonce | message)."""
    return Transaction.coinbase(
        address, amount, height,
        extra=struct.pack(">Q", extra_nonce) + message,
        timestamp=timestamp,
    )


@dataclass
class Block:
    header: BlockHeader
    txs: list[Transaction]

    @classmethod
    def create(
        cls,
        prev_hash: bytes,
        txs: list[Transaction],
        bits: int,
        *,
        timestamp: int | None = None,
    ) -> Block:
        """Блок с заполненным корнем Меркла (nonce = 0, ещё не добыт)."""
        header = BlockHeader(
            prev_hash=prev_hash,
            merkle_root=merkle_root([t.txid for t in txs]),
            timestamp=int(time.time()) if timestamp is None else timestamp,
            bits=bits,
        )
        return cls(header, list(txs))

    # ------------------------------------------------------------ свойства

    @property
    def hash(self) -> bytes:
        return self.header.hash

    @property
    def hash_hex(self) -> str:
        return self.header.hash_hex

    @property
    def size(self) -> int:
        return len(self.to_bytes())

    @property
    def coinbase(self) -> Transaction:
        return self.txs[0]

    def _coinbase_prefix(self) -> bytes:
        payload = self.coinbase.payload
        if len(payload) < COINBASE_PREFIX_SIZE:
            raise InvalidBlock("Слишком короткий payload у coinbase")
        return payload[:COINBASE_PREFIX_SIZE]

    @property
    def height(self) -> int:
        """Высота, записанная в coinbase."""
        return struct.unpack(">Q", self._coinbase_prefix()[:8])[0]

    @property
    def extra_nonce(self) -> int:
        return struct.unpack(">Q", self._coinbase_prefix()[8:])[0]

    def compute_merkle_root(self) -> bytes:
        return merkle_root([t.txid for t in self.txs])

    def set_extra_nonce(self, value: int) -> None:
        """Меняет extra_nonce в coinbase и пересчитывает корень Меркла в заголовке."""
        prefix = self._coinbase_prefix()
        self.coinbase.payload = (
            prefix[:8] + struct.pack(">Q", value) + self.coinbase.payload[COINBASE_PREFIX_SIZE:]
        )
        self.header.merkle_root = self.compute_merkle_root()

    # ------------------------------------------------------------ проверки

    def check_structure(self) -> None:
        """Проверки, не требующие знания о цепи и UTXO. Бросает ``InvalidBlock``."""
        if self.header.version != params.BLOCK_VERSION:
            raise InvalidBlock(f"Неподдерживаемая версия блока: {self.header.version}")
        if not self.txs:
            raise InvalidBlock("В блоке нет транзакций")
        if not self.txs[0].is_coinbase:
            raise InvalidBlock("Первая транзакция должна быть coinbase")
        if any(tx.is_coinbase for tx in self.txs[1:]):
            raise InvalidBlock("Coinbase допустима только первой")
        if len(self.coinbase.payload) < COINBASE_PREFIX_SIZE:
            raise InvalidBlock("Слишком короткий payload у coinbase")
        if self.size > params.MAX_BLOCK_SIZE:
            raise InvalidBlock("Блок больше MAX_BLOCK_SIZE")

        txids = set()
        for n, tx in enumerate(self.txs):
            try:
                tx.check_structure()
            except TransactionError as e:
                raise InvalidBlock(f"Транзакция #{n}: {e}") from e
            if tx.txid in txids:
                raise InvalidBlock(f"Транзакция #{n} повторяется в блоке")
            txids.add(tx.txid)

        if self.header.merkle_root != self.compute_merkle_root():
            raise InvalidBlock("Корень Меркла не совпадает с транзакциями")

    # ------------------------------------------------------------ сериализация

    def to_bytes(self) -> bytes:
        parts = [self.header.to_bytes(), struct.pack(">I", len(self.txs))]
        parts += [pack_blob(tx.to_bytes(), ">I") for tx in self.txs]
        return b"".join(parts)

    @classmethod
    def from_bytes(cls, data: bytes) -> Block:
        """Разбор блока. На повреждённых данных бросает ``ValueError``."""
        r = ByteReader(data)
        header = BlockHeader.from_bytes(r.read(BlockHeader.SIZE))
        txs = [Transaction.from_bytes(r.blob(">I")) for _ in range(r.unpack(">I")[0])]
        if not r.at_end:
            raise ValueError("Лишние данные после блока")
        return cls(header, txs)

    def to_dict(self) -> dict:
        h = self.header
        return {
            "hash": self.hash_hex,
            "version": h.version,
            "prev_hash": h.prev_hash.hex(),
            "merkle_root": h.merkle_root.hex(),
            "timestamp": h.timestamp,
            "bits": h.bits,
            "nonce": h.nonce,
            "txs": [tx.to_dict() for tx in self.txs],
        }

    @classmethod
    def from_dict(cls, data: dict) -> Block:
        header = BlockHeader(
            prev_hash=cu.from_hex(data["prev_hash"]),
            merkle_root=cu.from_hex(data["merkle_root"]),
            timestamp=int(data["timestamp"]),
            bits=int(data["bits"]),
            nonce=int(data["nonce"]),
            version=int(data["version"]),
        )
        block = cls(header, [Transaction.from_dict(t) for t in data["txs"]])
        if "hash" in data and data["hash"] != block.hash_hex:
            raise ValueError("hash не совпадает с содержимым блока")
        return block

    def __str__(self) -> str:
        return f"<block {self.hash_hex[:16]}… txs={len(self.txs)} size={self.size}>"
