"""Хранилище на SQLite: блоки, заголовки, undo-данные, UTXO, высоты coinbase, активная цепь.

Схема (``PRAGMA user_version`` = ``SCHEMA_VERSION``):

* ``blocks``          — индекс и тело каждого известного блока (включая боковые ветки); ``invalid`` — причина отказа;
* ``active_chain``    — высота → хеш блока активной цепи;
* ``undo``            — данные отката (потраченные выходы) для блоков активной цепи;
* ``utxo``            — непотраченные выходы активной цепи, индекс по адресу;
* ``coinbase_heights``— высота создания каждого coinbase-выхода активной цепи (для зрелости; включая потраченные);
* ``meta``            — служебное (хеш генезиса).

Все изменения одной операции ``Blockchain.add_block`` пишутся одной SQL-транзакцией (``transaction()``): при сбое
база остаётся в состоянии до операции. Пул сирот в базе не хранится.
"""

from __future__ import annotations

import sqlite3
import struct
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, NamedTuple, Sequence

import crypto_utils as cu
from block import Block
from serialization import ByteReader
from transactions import OutPoint, Transaction, TxOutput, TxUndo

SCHEMA_VERSION = 1
WORK_BYTES = 40  # суммарная работа, big-endian

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (
    hash BLOB PRIMARY KEY, prev_hash BLOB NOT NULL, height INTEGER NOT NULL,
    work BLOB NOT NULL, seq INTEGER NOT NULL, header BLOB NOT NULL, data BLOB NOT NULL, invalid TEXT
);
CREATE INDEX IF NOT EXISTS blocks_height ON blocks(height, seq);
CREATE TABLE IF NOT EXISTS undo (hash BLOB PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS active_chain (height INTEGER PRIMARY KEY, hash BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS utxo (
    txid BLOB NOT NULL, idx INTEGER NOT NULL, amount INTEGER NOT NULL, address TEXT NOT NULL,
    PRIMARY KEY (txid, idx)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS utxo_address ON utxo(address);
CREATE TABLE IF NOT EXISTS coinbase_heights (
    txid BLOB NOT NULL, idx INTEGER NOT NULL, height INTEGER NOT NULL, PRIMARY KEY (txid, idx)
) WITHOUT ROWID;
"""


class StorageError(Exception):
    """Ошибка хранилища (чужая или повреждённая база, несовместимая схема)."""


class NodeRow(NamedTuple):
    hash: bytes
    prev_hash: bytes
    height: int
    work: int
    seq: int
    header: bytes
    invalid: str | None


def application_order(block: Block) -> list[Transaction]:
    """Порядок применения транзакций блока к UTXO: сначала обычные, coinbase — последней (нужны комиссии)."""
    return [*block.txs[1:], block.txs[0]]


# ------------------------------------------------------------------ undo-данные

def encode_undo(undos: Sequence[TxUndo]) -> bytes:
    """Undo блока: для каждой транзакции (в порядке применения) — список потраченных выходов."""
    parts = [struct.pack(">I", len(undos))]
    for undo in undos:
        parts.append(struct.pack(">I", len(undo.spent)))
        for point, out in undo.spent:
            version, h160 = cu.b58check_decode(out.address)
            parts.append(point.txid + struct.pack(">IQ", point.index, out.amount) + version + h160)
    return b"".join(parts)


def decode_undo(data: bytes, block: Block) -> list[TxUndo]:
    """Восстанавливает ``TxUndo`` (созданные выходы берутся из транзакций блока)."""
    txs = application_order(block)
    try:
        r = ByteReader(data)
        (count,) = r.unpack(">I")
        if count != len(txs):
            raise StorageError("Число записей undo не совпадает с числом транзакций блока")
        undos = []
        for tx in txs:
            spent = []
            for _ in range(r.unpack(">I")[0]):
                txid = r.read(32)
                index, amount = r.unpack(">IQ")
                version, h160 = r.read(1), r.read(cu.HASH160_SIZE)
                spent.append((OutPoint(txid, index), TxOutput(amount, cu.b58check_encode(h160, version))))
            undos.append(TxUndo(spent, [p for p, _ in tx.outpoints()]))
        if not r.at_end:
            raise StorageError("Лишние данные в undo")
        return undos
    except ValueError as e:
        raise StorageError(f"Повреждённые undo-данные: {e}") from e


# ------------------------------------------------------------------ хранилище

class BlockStore:
    def __init__(self, path: str | Path) -> None:
        # Соединение создаётся в одном потоке, а используется рабочим потоком ноды (Node._call): check_same_thread=False
        # безопасен, т.к. к базе обращается только один поток за раз (см. AGENTS.md → «Сеть»).
        self._db = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)  # транзакциями управляем сами
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise StorageError(f"База новее программы: схема {version}, поддерживается {SCHEMA_VERSION}")
        self._db.executescript(SCHEMA)
        self._db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    # ------------------------------------------------------------ meta

    def get_meta(self, key: str) -> bytes | None:
        row = self._db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return None if row is None else bytes(row[0])

    def set_meta(self, key: str, value: bytes) -> None:
        self._db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    def is_empty(self) -> bool:
        return self.get_meta("genesis_hash") is None

    # ------------------------------------------------------------ запись

    def save_block(self, node_hash: bytes, prev_hash: bytes, height: int, work: int, seq: int,
                   header: bytes, data: bytes) -> None:
        self._db.execute(
            "INSERT OR IGNORE INTO blocks(hash, prev_hash, height, work, seq, header, data) VALUES (?,?,?,?,?,?,?)",
            (node_hash, prev_hash, height, work.to_bytes(WORK_BYTES, "big"), seq, header, data),
        )

    def mark_invalid(self, node_hash: bytes, reason: str) -> None:
        self._db.execute("UPDATE blocks SET invalid=? WHERE hash=?", (reason, node_hash))

    def set_active(self, height: int, node_hash: bytes) -> None:
        self._db.execute("INSERT OR REPLACE INTO active_chain(height, hash) VALUES (?, ?)", (height, node_hash))

    def apply_connect(self, height: int, node_hash: bytes, block: Block, undos: Sequence[TxUndo]) -> None:
        """Записывает подключение блока: изменения UTXO, высоты coinbase, undo, строку активной цепи."""
        for tx, undo in zip(application_order(block), undos):
            for point, _ in undo.spent:
                self._db.execute("DELETE FROM utxo WHERE txid=? AND idx=?", (point.txid, point.index))
            for point, out in tx.outpoints():
                self._db.execute(
                    "INSERT INTO utxo(txid, idx, amount, address) VALUES (?,?,?,?)",
                    (point.txid, point.index, out.amount, out.address),
                )
        for point, _ in block.coinbase.outpoints():
            self._db.execute(
                "INSERT OR REPLACE INTO coinbase_heights(txid, idx, height) VALUES (?,?,?)",
                (point.txid, point.index, height),
            )
        self._db.execute("INSERT OR REPLACE INTO undo(hash, data) VALUES (?, ?)", (node_hash, encode_undo(undos)))
        self.set_active(height, node_hash)

    def apply_disconnect(self, height: int, node_hash: bytes, block: Block, undos: Sequence[TxUndo]) -> None:
        """Записывает отключение блока (обратное к ``apply_connect``)."""
        for tx, undo in reversed(list(zip(application_order(block), undos))):
            for point, _ in tx.outpoints():
                self._db.execute("DELETE FROM utxo WHERE txid=? AND idx=?", (point.txid, point.index))
            for point, out in undo.spent:
                self._db.execute(
                    "INSERT INTO utxo(txid, idx, amount, address) VALUES (?,?,?,?)",
                    (point.txid, point.index, out.amount, out.address),
                )
        for point, _ in block.coinbase.outpoints():
            self._db.execute("DELETE FROM coinbase_heights WHERE txid=? AND idx=?", (point.txid, point.index))
        self._db.execute("DELETE FROM undo WHERE hash=?", (node_hash,))
        self._db.execute("DELETE FROM active_chain WHERE height=?", (height,))

    # ------------------------------------------------------------ чтение

    def load_nodes(self) -> list[NodeRow]:
        rows = self._db.execute(
            "SELECT hash, prev_hash, height, work, seq, header, invalid FROM blocks ORDER BY height, seq"
        )
        return [
            NodeRow(bytes(h), bytes(p), height, int.from_bytes(w, "big"), seq, bytes(hd), inv)
            for h, p, height, w, seq, hd, inv in rows
        ]

    def load_active(self) -> list[bytes]:
        return [bytes(r[0]) for r in self._db.execute("SELECT hash FROM active_chain ORDER BY height")]

    def load_utxo(self) -> Iterator[tuple[OutPoint, TxOutput]]:
        for txid, idx, amount, address in self._db.execute("SELECT txid, idx, amount, address FROM utxo"):
            yield OutPoint(bytes(txid), idx), TxOutput(amount, address)

    def load_coinbase_heights(self) -> dict[OutPoint, int]:
        return {
            OutPoint(bytes(t), i): h
            for t, i, h in self._db.execute("SELECT txid, idx, height FROM coinbase_heights")
        }

    def load_block(self, node_hash: bytes) -> Block:
        row = self._db.execute("SELECT data FROM blocks WHERE hash=?", (node_hash,)).fetchone()
        if row is None:
            raise KeyError(node_hash.hex())
        try:
            return Block.from_bytes(bytes(row[0]))
        except ValueError as e:
            raise StorageError(f"Повреждённый блок {node_hash.hex()}: {e}") from e

    def load_undo(self, node_hash: bytes) -> bytes | None:
        row = self._db.execute("SELECT data FROM undo WHERE hash=?", (node_hash,)).fetchone()
        return None if row is None else bytes(row[0])

    # ------------------------------------------------------------ запросы по индексу

    def address_balance(self, address: str) -> int:
        return self._db.execute("SELECT COALESCE(SUM(amount), 0) FROM utxo WHERE address=?", (address,)).fetchone()[0]

    def utxo_count(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM utxo").fetchone()[0]

    def utxo_total(self) -> int:
        return self._db.execute("SELECT COALESCE(SUM(amount), 0) FROM utxo").fetchone()[0]
