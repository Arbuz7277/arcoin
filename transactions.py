"""Транзакции в модели UTXO.

* ``OutPoint``    — ссылка на выход (txid, index).
* ``TxInput``     — вход: ссылка на тратимый выход + подпись и публичный ключ.
* ``TxOutput``    — выход: сумма + адрес получателя.
* ``Transaction`` — транзакция (сериализация, txid, подпись, проверка структуры).
* ``UTXOSet``     — непотраченные выходы: проверка, применение, откат.
* ``create_transfer`` — готовая подписанная транзакция «отправить N монет».

Принятые решения:

* Суммы — целые числа в минимальных единицах (``COIN`` единиц = 1 монета).
* ``txid`` = double_sha256 сериализации БЕЗ подписей. Эти же 32 байта подписывает
  каждый вход (аналог SIGHASH_ALL: подпись фиксирует все входы и выходы).
* Публичный ключ лежит во входе (Ed25519 не умеет восстанавливать ключ из подписи).
  Право тратить выход: ``address_matches_key(адрес_выхода, ключ)`` и
  ``verify(ключ, txid, подпись)``.
* Coinbase-транзакция создаёт монеты: один вход со ссылкой на нулевой txid.
  Для уникальности txid в ``payload`` кладут высоту блока.
"""

from __future__ import annotations

import json
import struct
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

import crypto_utils as cu
from amount import MAX_MONEY
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from serialization import ByteReader, pack_blob

TX_VERSION = 1
MAX_PAYLOAD_SIZE = 1024

TXID_SIZE = 32
SIGNATURE_SIZE = 64
PUBLIC_KEY_SIZE = 32
UINT32_MAX = 0xFFFFFFFF

COINBASE_TXID = bytes(TXID_SIZE)


# ------------------------------------------------------------- исключения

class TransactionError(Exception):
    """Базовая ошибка модуля."""


class InvalidTransaction(TransactionError):
    """Транзакция некорректна по структуре или по подписям."""


class MissingInput(TransactionError):
    """Вход ссылается на несуществующий (или уже потраченный) выход."""


class DoubleSpend(TransactionError):
    """Один и тот же выход потрачен дважды в одной транзакции."""


class InsufficientFunds(TransactionError):
    """Не хватает средств."""


# ------------------------------------------------------------------ структура

@dataclass(frozen=True)
class OutPoint:
    """Ссылка на конкретный выход конкретной транзакции."""

    txid: bytes
    index: int

    def __post_init__(self) -> None:
        if not isinstance(self.txid, bytes) or len(self.txid) != TXID_SIZE:
            raise ValueError(f"txid должен быть {TXID_SIZE} байтами")
        if not 0 <= self.index <= UINT32_MAX:
            raise ValueError("index вне диапазона uint32")

    def __str__(self) -> str:
        return f"{self.txid.hex()}:{self.index}"


COINBASE_OUTPOINT = OutPoint(COINBASE_TXID, UINT32_MAX)


@dataclass(frozen=True)
class TxOutput:
    """Выход: сумма, привязанная к адресу."""

    amount: int
    address: str

    def __post_init__(self) -> None:
        if isinstance(self.amount, bool) or not isinstance(self.amount, int):
            raise ValueError("amount должен быть целым числом")
        if not 0 < self.amount <= MAX_MONEY:
            raise ValueError(f"amount должен быть в диапазоне 1..{MAX_MONEY}")
        if not cu.is_valid_address(self.address):
            raise ValueError(f"Некорректный адрес: {self.address!r}")


@dataclass
class TxInput:
    """Вход: ссылка на тратимый выход + доказательство права владения."""

    outpoint: OutPoint
    signature: bytes = b""
    public_key: bytes = b""

    @property
    def is_signed(self) -> bool:
        return bool(self.signature and self.public_key)


@dataclass
class Transaction:
    """Транзакция UTXO: входы, выходы и служебные поля."""

    inputs: list[TxInput]
    outputs: list[TxOutput]
    version: int = TX_VERSION
    timestamp: int = field(default_factory=lambda: int(time.time()))
    payload: bytes = b""

    @classmethod
    def coinbase(
        cls,
        address: str,
        amount: int,
        height: int = 0,
        extra: bytes = b"",
        timestamp: int | None = None,
    ) -> Transaction:
        """Транзакция-эмиссия: создаёт ``amount`` монет для ``address``."""
        tx = cls(
            inputs=[TxInput(COINBASE_OUTPOINT)],
            outputs=[TxOutput(amount, address)],
            payload=struct.pack(">Q", height) + extra,
        )
        if timestamp is not None:
            tx.timestamp = timestamp
        return tx

    # ------------------------------------------------------------ свойства

    @property
    def is_coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].outpoint == COINBASE_OUTPOINT

    @property
    def txid(self) -> bytes:
        """Идентификатор транзакции (не зависит от подписей)."""
        return cu.double_sha256(self._serialize(with_signatures=False))

    @property
    def txid_hex(self) -> str:
        return self.txid.hex()

    @property
    def total_output(self) -> int:
        return sum(o.amount for o in self.outputs)

    def outpoints(self) -> Iterator[tuple[OutPoint, TxOutput]]:
        """Выходы этой транзакции вместе с их OutPoint."""
        txid = self.txid
        for i, out in enumerate(self.outputs):
            yield OutPoint(txid, i), out

    # ------------------------------------------------------------ подпись

    def sign(self, key: Ed25519PrivateKey, *indices: int) -> None:
        """Подписывает входы с номерами ``indices`` (без аргументов — все входы).

        Если входы принадлежат разным владельцам, вызывайте по разу для каждого ключа.
        """
        if self.is_coinbase:
            raise InvalidTransaction("Coinbase-транзакцию подписывать не нужно")
        signature, public_key = key.sign(self.txid), cu.public_key_to_raw(key)
        for i in indices or range(len(self.inputs)):
            self.inputs[i].signature = signature
            self.inputs[i].public_key = public_key

    # ------------------------------------------------------------ проверки

    def check_structure(self) -> None:
        """Проверки, не требующие знания о UTXO. Бросает ``InvalidTransaction``."""
        if self.version != TX_VERSION:
            raise InvalidTransaction(f"Неподдерживаемая версия: {self.version}")
        if not self.inputs:
            raise InvalidTransaction("Нет входов")
        if not self.outputs:
            raise InvalidTransaction("Нет выходов")
        if len(self.payload) > MAX_PAYLOAD_SIZE:
            raise InvalidTransaction("Слишком большой payload")
        if self.total_output > MAX_MONEY:
            raise InvalidTransaction("Сумма выходов превышает MAX_MONEY")

        if self.is_coinbase:
            if self.inputs[0].signature or self.inputs[0].public_key:
                raise InvalidTransaction("У coinbase-входа не должно быть подписи")
            return

        seen: set[OutPoint] = set()
        for inp in self.inputs:
            if inp.outpoint.txid == COINBASE_TXID:
                raise InvalidTransaction("Обычный вход ссылается на coinbase-заглушку")
            if inp.outpoint in seen:
                raise DoubleSpend(f"Выход {inp.outpoint} указан дважды")
            seen.add(inp.outpoint)
            if inp.signature and len(inp.signature) != SIGNATURE_SIZE:
                raise InvalidTransaction("Некорректная длина подписи")
            if inp.public_key and len(inp.public_key) != PUBLIC_KEY_SIZE:
                raise InvalidTransaction("Некорректная длина публичного ключа")

    # ------------------------------------------------------------ сериализация

    def _serialize(self, with_signatures: bool) -> bytes:
        parts = [struct.pack(">IQI", self.version, self.timestamp, len(self.inputs))]
        for inp in self.inputs:
            parts.append(inp.outpoint.txid + struct.pack(">I", inp.outpoint.index))
            if with_signatures:
                parts.append(pack_blob(inp.signature, ">B") + pack_blob(inp.public_key, ">B"))
        parts.append(struct.pack(">I", len(self.outputs)))
        for out in self.outputs:
            version, h160 = cu.b58check_decode(out.address)
            parts.append(struct.pack(">Q", out.amount) + version + h160)
        parts.append(pack_blob(self.payload, ">I"))
        return b"".join(parts)

    def to_bytes(self) -> bytes:
        """Полная сериализация (с подписями) — для хранения и передачи по сети."""
        return self._serialize(with_signatures=True)

    @classmethod
    def from_bytes(cls, data: bytes) -> Transaction:
        r = ByteReader(data)
        version, timestamp, n_inputs = r.unpack(">IQI")
        inputs = [
            TxInput(OutPoint(r.read(TXID_SIZE), r.unpack(">I")[0]), r.blob(">B"), r.blob(">B"))
            for _ in range(n_inputs)
        ]
        outputs = []
        for _ in range(r.unpack(">I")[0]):
            (amount,) = r.unpack(">Q")
            address_version, h160 = r.read(1), r.read(cu.HASH160_SIZE)
            outputs.append(TxOutput(amount, cu.b58check_encode(h160, address_version)))
        payload = r.blob(">I")
        if not r.at_end:
            raise ValueError("Лишние данные после транзакции")
        return cls(inputs, outputs, version, timestamp, payload)

    def to_dict(self) -> dict:
        return {
            "txid": self.txid_hex,
            "version": self.version,
            "timestamp": self.timestamp,
            "payload": self.payload.hex(),
            "inputs": [
                {
                    "txid": i.outpoint.txid.hex(),
                    "index": i.outpoint.index,
                    "signature": i.signature.hex(),
                    "public_key": i.public_key.hex(),
                }
                for i in self.inputs
            ],
            "outputs": [{"amount": o.amount, "address": o.address} for o in self.outputs],
        }

    @classmethod
    def from_dict(cls, data: dict) -> Transaction:
        tx = cls(
            inputs=[
                TxInput(
                    OutPoint(cu.from_hex(i["txid"]), int(i["index"])),
                    cu.from_hex(i.get("signature", "")),
                    cu.from_hex(i.get("public_key", "")),
                )
                for i in data["inputs"]
            ],
            outputs=[TxOutput(int(o["amount"]), o["address"]) for o in data["outputs"]],
            version=int(data.get("version", TX_VERSION)),
            timestamp=int(data["timestamp"]),
            payload=cu.from_hex(data.get("payload", "")),
        )
        if "txid" in data and data["txid"] != tx.txid_hex:
            raise ValueError("txid не совпадает с содержимым транзакции")
        return tx

    def to_json(self, **kwargs) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, **kwargs)

    @classmethod
    def from_json(cls, text: str) -> Transaction:
        return cls.from_dict(json.loads(text))

    def __str__(self) -> str:
        kind = "coinbase" if self.is_coinbase else "tx"
        return (
            f"<{kind} {self.txid_hex[:16]}… "
            f"in={len(self.inputs)} out={len(self.outputs)} sum={self.total_output}>"
        )


# ------------------------------------------------------------------ набор UTXO

@dataclass
class TxUndo:
    """Данные для отката применённой транзакции."""

    spent: list[tuple[OutPoint, TxOutput]]
    created: list[OutPoint]


class UTXOSet:
    """Множество непотраченных выходов с индексом по адресам."""

    def __init__(self) -> None:
        self._utxos: dict[OutPoint, TxOutput] = {}
        self._by_address: dict[str, set[OutPoint]] = {}

    def __len__(self) -> int:
        return len(self._utxos)

    def __contains__(self, outpoint: OutPoint) -> bool:
        return outpoint in self._utxos

    def __iter__(self) -> Iterator[tuple[OutPoint, TxOutput]]:
        return iter(self._utxos.items())

    def get(self, outpoint: OutPoint) -> TxOutput | None:
        return self._utxos.get(outpoint)

    def insert(self, outpoint: OutPoint, output: TxOutput) -> None:
        """Добавляет выход без проверок (загрузка состояния из хранилища)."""
        self._add(outpoint, output)

    def copy(self) -> UTXOSet:
        clone = UTXOSet()
        clone._utxos = dict(self._utxos)
        clone._by_address = {a: set(s) for a, s in self._by_address.items()}
        return clone

    def total_supply(self) -> int:
        return sum(o.amount for o in self._utxos.values())

    # ------------------------------------------------------------ по адресу

    def utxos_for(self, address: str) -> list[tuple[OutPoint, TxOutput]]:
        """Все непотраченные выходы адреса (стабильный порядок)."""
        points = sorted(self._by_address.get(address, ()), key=lambda p: (p.txid, p.index))
        return [(p, self._utxos[p]) for p in points]

    def balance(self, address: str) -> int:
        return sum(out.amount for _, out in self.utxos_for(address))

    def select_coins(
        self, address: str, target: int
    ) -> tuple[list[tuple[OutPoint, TxOutput]], int]:
        """Выбирает выходы адреса на сумму >= ``target`` (сначала самые крупные).

        Возвращает (выбранные выходы, их суммарная стоимость).
        """
        if target <= 0:
            raise ValueError("target должен быть положительным")
        selected, total = [], 0
        for item in sorted(self.utxos_for(address), key=lambda it: it[1].amount, reverse=True):
            selected.append(item)
            total += item[1].amount
            if total >= target:
                return selected, total
        raise InsufficientFunds(f"Нужно {target}, доступно {total} (адрес {address})")

    # ------------------------------------------------------------ проверка

    def validate(self, tx: Transaction, lookup: Callable[[OutPoint], TxOutput | None] | None = None) -> int:
        """Полная проверка обычной транзакции. Возвращает комиссию.

        Состояние набора не меняется. ``lookup`` — необязательная замена поиска выхода
        (например, mempool подмешивает выходы неподтверждённых транзакций).
        """
        find = lookup or self._utxos.get
        tx.check_structure()
        if tx.is_coinbase:
            raise InvalidTransaction("Для coinbase используйте apply(..., max_coinbase=...)")

        message, total_in = tx.txid, 0
        for n, inp in enumerate(tx.inputs):
            prev = find(inp.outpoint)
            if prev is None:
                raise MissingInput(f"Вход #{n}: выход {inp.outpoint} не найден или уже потрачен")
            if not inp.is_signed:
                raise InvalidTransaction(f"Вход #{n} не подписан")
            if not cu.address_matches_key(prev.address, inp.public_key):
                raise InvalidTransaction(f"Вход #{n}: ключ не соответствует адресу выхода")
            if not cu.verify(inp.public_key, message, inp.signature):
                raise InvalidTransaction(f"Вход #{n}: неверная подпись")
            total_in += prev.amount

        if total_in < tx.total_output:
            raise InsufficientFunds(f"Входы ({total_in}) меньше выходов ({tx.total_output})")
        return total_in - tx.total_output

    # ------------------------------------------------------------ изменение

    def apply(self, tx: Transaction, *, max_coinbase: int | None = None) -> TxUndo:
        """Проверяет и применяет транзакцию атомарно (при ошибке состояние не меняется).

        Для coinbase можно задать ``max_coinbase`` — предельную сумму эмиссии.
        """
        if tx.is_coinbase:
            tx.check_structure()
            if max_coinbase is not None and tx.total_output > max_coinbase:
                raise InvalidTransaction("Coinbase выдаёт больше допустимого")
        else:
            self.validate(tx)

        new_outputs = list(tx.outpoints())
        for point, _ in new_outputs:
            if point in self._utxos:
                raise InvalidTransaction(f"Выход {point} уже существует")

        spent = [] if tx.is_coinbase else [(i.outpoint, self._remove(i.outpoint)) for i in tx.inputs]
        for point, out in new_outputs:
            self._add(point, out)
        return TxUndo(spent, [p for p, _ in new_outputs])

    def revert(self, undo: TxUndo) -> None:
        """Откатывает применённую транзакцию (откаты делают в обратном порядке)."""
        for point in undo.created:
            if point not in self._utxos:
                raise TransactionError(f"Нельзя откатить: выход {point} уже потрачен")
        for point in undo.created:
            self._remove(point)
        for point, out in undo.spent:
            self._add(point, out)

    def apply_many(self, txs: Iterable[Transaction]) -> list[TxUndo]:
        """Применяет список транзакций «всё или ничего» (например, блок)."""
        undos: list[TxUndo] = []
        try:
            for tx in txs:
                undos.append(self.apply(tx))
        except Exception:
            for undo in reversed(undos):
                self.revert(undo)
            raise
        return undos

    # ------------------------------------------------------------ внутреннее

    def _add(self, point: OutPoint, out: TxOutput) -> None:
        self._utxos[point] = out
        self._by_address.setdefault(out.address, set()).add(point)

    def _remove(self, point: OutPoint) -> TxOutput:
        out = self._utxos.pop(point)
        bucket = self._by_address[out.address]
        bucket.discard(point)
        if not bucket:
            del self._by_address[out.address]
        return out


# ------------------------------------------------------------------ помощники

def address_of(key: Ed25519PrivateKey) -> str:
    """Адрес, соответствующий приватному ключу."""
    return cu.make_address(cu.public_key_to_raw(key))


def create_transfer(
    utxo_set: UTXOSet,
    key: Ed25519PrivateKey,
    to_address: str,
    amount: int,
    *,
    fee: int = 0,
    change_address: str | None = None,
) -> Transaction:
    """Готовая подписанная транзакция «отправить ``amount`` на ``to_address``».

    Сама подбирает входы, формирует сдачу (по умолчанию — на адрес отправителя).
    Состояние ``utxo_set`` не меняется — чтобы применить, вызовите ``utxo_set.apply(tx)``.
    """
    if amount <= 0 or fee < 0:
        raise ValueError("amount должен быть > 0, fee — >= 0")
    sender = address_of(key)
    selected, total = utxo_set.select_coins(sender, amount + fee)

    outputs = [TxOutput(amount, to_address)]
    if change := total - amount - fee:
        outputs.append(TxOutput(change, change_address or sender))

    tx = Transaction([TxInput(point) for point, _ in selected], outputs)
    tx.check_structure()
    tx.sign(key)
    return tx
