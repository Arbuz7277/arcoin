"""Mempool: неподтверждённые транзакции, политика приёма, комиссии за байт, сборка блока.

Что делает:

* ``add(tx)`` — проверка (структура, подписи и суммы через ``UTXOSet.validate`` с подмешиванием выходов
  других транзакций mempool, зрелость coinbase для следующего блока, политика), затем приём;
  неподходящая транзакция — ``TxRejected`` с кодом причины. Можно тратить выходы неподтверждённых
  транзакций (цепочки, CPFP), с лимитами предков/потомков.
* Конфликты (два тратят один выход) не разрешаются: вторая отклоняется (замены по комиссии — RBF — нет).
* Привязка к цепи ленивая: ``sync()`` вызывается из ``add``/``select``/``create_block_template`` сама. Если
  вершина цепи просто выросла — из пула убираются подтверждённые и конфликтующие транзакции; при реорганизации пул
  пересобирается: сначала транзакции отключённых блоков, затем прежние записи, всё через обычную проверку.
* Сборка блока: пакеты «транзакция + её неподтверждённые предки» сортируются по комиссии за байт пакета
  (статические оценки, без пересчёта после выбора — упрощение), предки всегда раньше потомков.
* Политика (минимальная комиссия, пыль, размеры, лимиты, срок жизни) — НЕ консенсус, у каждой ноды своя.
  Значения по умолчанию в ``MempoolPolicy`` ждут подтверждения владельца (см. DECISIONS.md).
* Пул живёт в памяти и при перезапуске пустеет.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Callable, Iterable

import params
from block import Block, InvalidBlock
from blockchain import Blockchain
from transactions import MissingInput, OutPoint, Transaction, TransactionError, TxOutput

# Запас в блоке под заголовок, счётчик транзакций и coinbase.
BLOCK_RESERVE = 1_000
TX_FRAMING = 4  # префикс длины транзакции в сериализации блока


class MempoolError(Exception):
    """Базовая ошибка mempool."""


class TxRejected(MempoolError):
    """Транзакция не принята. ``code`` — короткий машинный код причины."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class MempoolPolicy:
    """Политика приёма (не консенсус). Суммы — в ARCm."""

    min_fee_rate: int = 1                 # ARCm за байт сериализованной транзакции
    dust_limit: int = 1_000               # минимальная сумма выхода
    max_tx_size: int = 100_000            # байт
    max_pool_bytes: int = 20_000_000      # суммарный размер пула
    max_ancestors: int = 25               # предков в пуле (включая саму транзакцию)
    max_ancestor_bytes: int = 101_000
    max_descendants: int = 25             # потомков у любого предка (включая его самого)
    expiry_seconds: int = 14 * 24 * 3600  # срок жизни записи
    max_future_drift: int = params.MAX_FUTURE_DRIFT  # метка транзакции не позже now + это


@dataclass(eq=False)
class MempoolEntry:
    tx: Transaction
    txid: bytes
    size: int
    fee: int
    added_at: int
    parents: set[bytes] = field(default_factory=set)    # txid предков-родителей, которые тоже в пуле
    children: set[bytes] = field(default_factory=set)

    @property
    def fee_rate(self) -> Fraction:
        """Комиссия за байт (ARCm/байт), точная дробь."""
        return Fraction(self.fee, self.size)


class Mempool:
    def __init__(
        self,
        chain: Blockchain,
        policy: MempoolPolicy | None = None,
        *,
        time_func: Callable[[], int] | None = None,
    ) -> None:
        self._chain = chain
        self.policy = policy or MempoolPolicy()
        self._time = time_func or (lambda: int(time.time()))
        self._entries: dict[bytes, MempoolEntry] = {}   # порядок вставки: предки раньше потомков
        self._spent: dict[OutPoint, bytes] = {}          # выход -> txid, который его тратит
        self._created: dict[OutPoint, TxOutput] = {}     # выходы транзакций пула
        self._bytes = 0
        self._tip = chain.tip_hash

    # ------------------------------------------------------------ запросы

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, txid: bytes) -> bool:
        return txid in self._entries

    @property
    def total_bytes(self) -> int:
        return self._bytes

    @property
    def total_fees(self) -> int:
        return sum(e.fee for e in self._entries.values())

    def get(self, txid: bytes) -> MempoolEntry | None:
        return self._entries.get(txid)

    def entries(self) -> list[MempoolEntry]:
        """Записи от самой «дорогой» (комиссия за байт) к самой дешёвой."""
        return sorted(self._entries.values(), key=lambda e: e.fee_rate, reverse=True)

    def spender_of(self, outpoint: OutPoint) -> bytes | None:
        return self._spent.get(outpoint)

    # ------------------------------------------------------------ приём

    def add(self, tx: Transaction) -> MempoolEntry:
        """Проверяет и принимает транзакцию. Бросает ``TxRejected``."""
        self.sync()
        entry = self._validate(tx)
        self._insert(entry)
        self._trim()
        if entry.txid not in self._entries:
            raise TxRejected("pool_full", "Пул переполнен, комиссия слишком низкая")
        return entry

    def _validate(self, tx: Transaction, added_at: int | None = None) -> MempoolEntry:
        policy, now = self.policy, self._time()
        try:
            tx.check_structure()
        except TransactionError as e:
            raise TxRejected("invalid", str(e)) from e
        if tx.is_coinbase:
            raise TxRejected("coinbase", "Coinbase-транзакции в mempool не принимаются")
        txid = tx.txid
        if txid in self._entries:
            raise TxRejected("duplicate", "Транзакция уже в mempool")
        size = len(tx.to_bytes())
        if size > policy.max_tx_size:
            raise TxRejected("too_large", f"Транзакция {size} байт > {policy.max_tx_size}")
        if tx.timestamp > now + policy.max_future_drift:
            raise TxRejected("future", "Метка времени транзакции слишком далеко в будущем")
        for out in tx.outputs:
            if out.amount < policy.dust_limit:
                raise TxRejected("dust", f"Выход {out.amount} меньше предела пыли {policy.dust_limit}")

        parents: set[bytes] = set()
        height = self._chain.height + 1
        for n, inp in enumerate(tx.inputs):
            spender = self._spent.get(inp.outpoint)
            if spender is not None:
                raise TxRejected("conflict", f"Вход #{n} уже тратится транзакцией {spender.hex()[:16]}… (RBF нет)")
            if inp.outpoint in self._created:
                parents.add(inp.outpoint.txid)
            elif not self._chain.is_mature(inp.outpoint, height):
                raise TxRejected("immature", f"Вход #{n}: coinbase-выход ещё не созрел к блоку {height}")

        try:
            fee = self._chain.utxo.validate(tx, lookup=self._lookup)
        except TransactionError as e:
            code = "missing_inputs" if isinstance(e, MissingInput) else "invalid"
            raise TxRejected(code, str(e)) from e
        if fee < policy.min_fee_rate * size:
            raise TxRejected("low_fee", f"Комиссия {fee} < {policy.min_fee_rate * size} ({policy.min_fee_rate} ARCm/байт)")

        ancestors = self._ancestors(parents)
        if len(ancestors) + 1 > policy.max_ancestors:
            raise TxRejected("too_many_ancestors", "Слишком длинная цепочка неподтверждённых предков")
        if size + sum(self._entries[a].size for a in ancestors) > policy.max_ancestor_bytes:
            raise TxRejected("too_many_ancestors", "Слишком большой суммарный размер предков")
        for a in ancestors:
            if len(self._descendants(a)) + 2 > policy.max_descendants:   # предок + его потомки + новая
                raise TxRejected("too_many_descendants", "У предка слишком много неподтверждённых потомков")

        return MempoolEntry(tx, txid, size, fee, now if added_at is None else added_at, parents)

    def _lookup(self, outpoint: OutPoint) -> TxOutput | None:
        out = self._created.get(outpoint)
        return out if out is not None else self._chain.utxo.get(outpoint)

    def _insert(self, entry: MempoolEntry) -> None:
        self._entries[entry.txid] = entry
        self._bytes += entry.size
        for inp in entry.tx.inputs:
            self._spent[inp.outpoint] = entry.txid
        for point, out in entry.tx.outpoints():
            self._created[point] = out
        for parent in entry.parents:
            self._entries[parent].children.add(entry.txid)

    # ------------------------------------------------------------ родство

    def _ancestors(self, parents: Iterable[bytes]) -> set[bytes]:
        seen: set[bytes] = set()
        stack = list(parents)
        while stack:
            txid = stack.pop()
            if txid not in seen:
                seen.add(txid)
                stack.extend(self._entries[txid].parents)
        return seen

    def _descendants(self, txid: bytes) -> set[bytes]:
        """Потомки ``txid`` (без него самого)."""
        seen: set[bytes] = set()
        stack = list(self._entries[txid].children)
        while stack:
            child = stack.pop()
            if child not in seen:
                seen.add(child)
                stack.extend(self._entries[child].children)
        return seen

    # ------------------------------------------------------------ удаление

    def remove(self, txid: bytes, *, recursive: bool = True) -> list[bytes]:
        """Удаляет транзакцию (и её потомков, если ``recursive``). Возвращает удалённые txid."""
        if txid not in self._entries:
            return []
        victims = [txid]
        if recursive:
            order = {t: i for i, t in enumerate(self._entries)}
            victims += sorted(self._descendants(txid), key=order.__getitem__, reverse=True)  # потомки раньше предков
        for victim in victims:
            self._drop(victim)
        return victims

    def _drop(self, txid: bytes) -> None:
        entry = self._entries.pop(txid)
        self._bytes -= entry.size
        for inp in entry.tx.inputs:
            if self._spent.get(inp.outpoint) == txid:
                del self._spent[inp.outpoint]
        for point, _ in entry.tx.outpoints():
            self._created.pop(point, None)
        for parent in entry.parents:
            if parent in self._entries:
                self._entries[parent].children.discard(txid)
        for child in entry.children:
            if child in self._entries:
                self._entries[child].parents.discard(txid)

    def expire(self, now: int | None = None) -> list[bytes]:
        """Удаляет записи старше ``expiry_seconds`` вместе с потомками."""
        now = self._time() if now is None else now
        removed: list[bytes] = []
        for txid, e in list(self._entries.items()):
            if txid in self._entries and now - e.added_at > self.policy.expiry_seconds:
                removed += self.remove(txid)
        return removed

    def _trim(self) -> None:
        """Выбрасывает самые дешёвые записи (с потомками), пока пул больше лимита."""
        while self._bytes > self.policy.max_pool_bytes and self._entries:
            worst = min(self._entries.values(), key=lambda e: (e.fee_rate, -e.added_at))
            self.remove(worst.txid)

    # ------------------------------------------------------------ согласование с цепью

    def sync(self) -> None:
        """Приводит пул в соответствие с текущей вершиной цепи."""
        new_tip = self._chain.tip_hash
        if new_tip == self._tip:
            return
        disconnected, connected = self._chain.path_between(self._tip, new_tip)
        self._tip = new_tip
        if disconnected:
            self._rebuild(disconnected)
        else:
            for node in connected:
                self._remove_for_block(node.block)

    def _remove_for_block(self, block: Block) -> None:
        for tx in block.txs[1:]:
            self.remove(tx.txid, recursive=False)        # подтверждена: потомки остаются
            for inp in tx.inputs:
                spender = self._spent.get(inp.outpoint)
                if spender is not None:
                    self.remove(spender)                  # конфликт с блоком: выбрасываем с потомками

    def _rebuild(self, disconnected) -> None:
        """Реорганизация: прежние записи и транзакции отключённых блоков проходят проверку заново."""
        old = list(self._entries.values())
        returning = [tx for node in reversed(disconnected) for tx in node.block.txs[1:]]
        self._entries.clear()
        self._spent.clear()
        self._created.clear()
        self._bytes = 0
        for tx in returning:
            self._try_readd(tx, None)
        for e in old:
            self._try_readd(e.tx, e.added_at)

    def _try_readd(self, tx: Transaction, added_at: int | None) -> None:
        try:
            entry = self._validate(tx, added_at)
        except TxRejected:
            return
        self._insert(entry)
        self._trim()

    # ------------------------------------------------------------ сборка блока

    def select_transactions(self, max_bytes: int | None = None) -> list[Transaction]:
        """Транзакции для блока: лучшие пакеты по комиссии за байт, предки раньше потомков."""
        self.sync()
        budget = (params.MAX_BLOCK_SIZE - BLOCK_RESERVE) if max_bytes is None else max_bytes

        def package(entry: MempoolEntry) -> list[MempoolEntry]:
            ids = self._ancestors(entry.parents) | {entry.txid}
            return [e for txid, e in self._entries.items() if txid in ids]   # порядок вставки — топологический

        scored = []
        for entry in self._entries.values():
            pkg = package(entry)
            size = sum(p.size + TX_FRAMING for p in pkg)
            scored.append((Fraction(sum(p.fee for p in pkg), size), entry.txid))
        scored.sort(key=lambda s: s[0], reverse=True)

        chosen: dict[bytes, MempoolEntry] = {}
        used = 0
        for _, txid in scored:
            if txid in chosen:
                continue
            pkg = [p for p in package(self._entries[txid]) if p.txid not in chosen]
            size = sum(p.size + TX_FRAMING for p in pkg)
            if used + size > budget:
                continue
            for p in pkg:
                chosen[p.txid] = p
            used += size
        # итоговый порядок — порядок вставки (предки раньше потомков)
        return [e.tx for txid, e in self._entries.items() if txid in chosen]

    def create_block_template(
        self,
        miner_address: str,
        *,
        timestamp: int | None = None,
        message: bytes = b"",
    ) -> Block:
        """Блок над вершиной цепи с лучшими транзакциями пула и coinbase (награда + комиссии). Ещё не добыт."""
        txs = self.select_transactions()
        try:
            return self._chain.create_block_template(miner_address, txs, timestamp=timestamp, message=message)
        except (TransactionError, InvalidBlock) as e:
            raise MempoolError(f"Шаблон блока не собран: {e}") from e
