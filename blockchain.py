"""Цепь блоков и состояние: валидация, ветки, сироты, выбор по работе, реорганизации.

Модель (как в биткоине):

* Каждый принятый блок хранится в индексе (``BlockNode``) вместе с высотой и суммарной
  работой цепи до него. Блоки на боковых ветках проходят проверки, не требующие состояния
  (структура, PoW, bits, время, высота), а транзакции проверяются при подключении к
  активной цепи.
* Активная цепь — ветка с наибольшей суммарной работой (``consensus.block_work``).
  При равной работе остаётся та, что пришла раньше. Если ветка обгоняет активную, делается
  реорганизация: откат блоков до точки ветвления (по ``TxUndo``) и подключение новых.
  Любая ошибка при подключении откатывает всё назад, а виновный блок помечается недействительным.
* Блок, чей родитель ещё неизвестен, попадает в пул сирот (после проверки структуры и PoW,
  чтобы мусор не засорял пул) и разбирается, когда появится родитель.
* Состояние (UTXO) хранится только для активной цепи, в памяти. Хранилище — этап 4.
* Зрелость coinbase: выход можно тратить через ``COINBASE_MATURITY`` блоков после создания.
  Высоты создания coinbase-выходов ``_coinbase_height`` хранятся, пока блок на активной цепи
  (в том числе для потраченных выходов — это нужно, чтобы корректно откатывать реорганизации).
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

import consensus
import params
import storage as st
from block import Block, BlockHeader, InvalidBlock, make_coinbase
from genesis import make_genesis_block
from transactions import OutPoint, Transaction, TransactionError, TxUndo, UTXOSet

MAX_ORPHAN_BLOCKS = 100  # не консенсус: размер пула блоков-сирот (штук)
MAX_ORPHAN_BYTES = 16_000_000   # и в байтах: иначе 100 блоков по 1 МБ съедят память
MAX_HEADERS_PER_REQUEST = 2000
MAX_LOCATOR = 64

# Статусы результата ``add_block``.
EXTENDED = "extended"        # блок продлил активную цепь
REORG = "reorg"              # блок вызвал реорганизацию
SIDE_BRANCH = "side_branch"  # блок принят на боковую ветку (пока не лучшую)
ORPHAN = "orphan"            # родитель неизвестен, блок ждёт в пуле сирот
DUPLICATE = "duplicate"      # блок уже известен


@dataclass(eq=False)
class BlockNode:
    """Запись индекса блоков.

    С хранилищем тело блока в памяти не держится: ``block`` подгружается из базы по требованию.
    """

    hash: bytes
    _block: Block | None
    parent: BlockNode | None
    height: int
    work: int                      # суммарная работа цепи до этого блока включительно
    seq: int                       # порядок получения (при равной работе выигрывает меньший)
    undo: list[TxUndo] | None = None   # в памяти — пока блок на активной цепи (с хранилищем — до записи)
    invalid: str | None = None         # причина, если блок не удалось подключить
    header: BlockHeader | None = None
    loader: Callable[[bytes], Block] | None = None

    def __post_init__(self) -> None:
        if self.header is None:
            self.header = self._block.header  # type: ignore[union-attr]

    @property
    def block(self) -> Block:
        if self._block is not None:
            return self._block
        if self.loader is None:
            raise RuntimeError("Тело блока недоступно")
        return self.loader(self.hash)

    @property
    def timestamp(self) -> int:
        return self.header.timestamp  # type: ignore[union-attr]


@dataclass
class Reorg:
    """Итог смены активной цепи (хеши от вершины к точке ветвления / от точки к вершине)."""

    disconnected: list[bytes]
    connected: list[bytes]

    @property
    def fork_depth(self) -> int:
        return len(self.disconnected)


@dataclass
class AddResult:
    status: str
    block_hash: bytes
    height: int | None = None
    reorg: Reorg | None = None
    connected_orphans: list[AddResult] = field(default_factory=list)
    orphan_errors: list[tuple[bytes, str]] = field(default_factory=list)

    @property
    def hash_hex(self) -> str:
        return self.block_hash.hex()


class Blockchain:
    def __init__(
        self,
        genesis: Block | None = None,
        *,
        time_func: Callable[[], int] | None = None,
        storage: str | Path | None = None,
    ) -> None:
        """``storage`` — путь к файлу SQLite. Если база уже есть, состояние читается из неё
        (её генезис должен совпасть с ``genesis``); иначе создаётся новая. Без ``storage`` всё живёт в памяти."""
        self._time = time_func or (lambda: int(time.time()))
        self._utxo = UTXOSet()
        self._coinbase_height: dict[OutPoint, int] = {}
        self._nodes: dict[bytes, BlockNode] = {}
        self._active: list[BlockNode] = []
        self._candidates: set[bytes] = set()
        self._orphans: OrderedDict[bytes, Block] = OrderedDict()
        self._orphans_by_prev: dict[bytes, list[bytes]] = {}
        self._orphan_sizes: dict[bytes, int] = {}
        self._orphan_bytes = 0
        self._seq = 0
        self._journal: list[tuple] = []
        self._broken = False
        self._store: st.BlockStore | None = None

        genesis = genesis or make_genesis_block()
        genesis.check_structure()
        if genesis.header.prev_hash != bytes(32) or genesis.height != 0:
            raise InvalidBlock("Генезис: prev_hash должен быть нулевым, высота — 0")
        genesis_hash = genesis.hash
        consensus.check_proof_of_work(genesis.header)

        if storage is not None:
            self._store = st.BlockStore(storage)
        if self._store is not None and not self._store.is_empty():
            try:
                self._load(genesis_hash)
                self._activate_best_chain()   # самолечение: вдруг активная цепь не лучшая
                self._flush()
            except BaseException:
                self._store.close()
                raise
            return

        node = BlockNode(
            genesis_hash, genesis, None, 0, consensus.block_work(genesis.header.bits), self._next_seq(),
            loader=self._store.load_block if self._store else None,
        )
        self._nodes[genesis_hash] = node
        self._active.append(node)
        self._candidates.add(genesis_hash)
        # Coinbase генезиса в UTXO не попадает (сжигаемый адрес).
        self._journal.append(("genesis", node))
        self._flush()

    def _load(self, genesis_hash: bytes) -> None:
        store = self._store
        assert store is not None
        if store.get_meta("genesis_hash") != genesis_hash:
            raise st.StorageError("База относится к другой сети (генезис не совпадает)")
        for row in store.load_nodes():
            parent = self._nodes.get(row.prev_hash) if row.height > 0 else None
            if row.height > 0 and (parent is None or parent.height != row.height - 1):
                raise st.StorageError(f"Повреждённый индекс блоков: {row.hash.hex()}")
            self._nodes[row.hash] = BlockNode(
                row.hash, None, parent, row.height, row.work, row.seq,
                invalid=row.invalid, header=BlockHeader.from_bytes(row.header), loader=store.load_block,
            )
            self._seq = max(self._seq, row.seq)
        for height, h in enumerate(store.load_active()):
            node = self._nodes.get(h)
            if node is None or node.height != height or (height and node.parent is not self._active[-1]):
                raise st.StorageError(f"Повреждённая активная цепь на высоте {height}")
            self._active.append(node)
        if not self._active or self._active[0].hash != genesis_hash:
            raise st.StorageError("В базе нет активной цепи от генезиса")
        for point, out in store.load_utxo():
            self._utxo.insert(point, out)
        self._coinbase_height = store.load_coinbase_heights()
        with_children = {n.parent.hash for n in self._nodes.values() if n.parent is not None}
        self._candidates = {h for h in self._nodes if h not in with_children}
        self._candidates |= {n.parent.hash for n in self._nodes.values() if n.invalid is not None and n.parent}

    def close(self) -> None:
        """Закрывает базу (если она есть). Цепью после этого пользоваться нельзя."""
        if self._store is not None:
            self._store.close()
            self._store = None

    def __enter__(self) -> Blockchain:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------ запись в хранилище

    def _flush(self) -> None:
        """Записывает накопленный журнал изменений одной транзакцией SQLite."""
        journal, self._journal = self._journal, []
        store = self._store
        if store is None or not journal:
            return
        try:
            with store.transaction():
                for event in journal:
                    kind, node = event[0], event[1]
                    if kind in ("genesis", "node"):
                        parent_hash = node.parent.hash if node.parent else bytes(32)
                        store.save_block(node.hash, parent_hash, node.height, node.work, node.seq,
                                         node.header.to_bytes(), node.block.to_bytes())
                        if kind == "genesis":
                            store.set_meta("genesis_hash", node.hash)
                            store.set_active(0, node.hash)
                    elif kind == "invalid":
                        store.mark_invalid(node.hash, node.invalid)
                    elif kind == "connect":
                        store.apply_connect(node.height, node.hash, node.block, event[2])
                    elif kind == "disconnect":
                        store.apply_disconnect(node.height, node.hash, node.block, event[2])
        except BaseException:
            self._broken = True   # память и база разошлись: цепь надо открыть заново
            raise
        for event in journal:     # память освобождаем только после успешной записи
            node = event[1]
            if event[0] in ("genesis", "node"):
                node._block = None
                node.loader = store.load_block
            elif event[0] == "connect":
                node.undo = None

    # ------------------------------------------------------------ запросы

    @property
    def tip(self) -> BlockNode:
        return self._active[-1]

    @property
    def height(self) -> int:
        return self.tip.height

    @property
    def tip_hash(self) -> bytes:
        return self.tip.hash

    @property
    def chain_work(self) -> int:
        return self.tip.work

    @property
    def genesis_hash(self) -> bytes:
        return self._active[0].hash

    @property
    def utxo(self) -> UTXOSet:
        """Состояние активной цепи. Только для чтения: меняет его лишь сама цепь."""
        return self._utxo

    def balance(self, address: str) -> int:
        return self._utxo.balance(address)

    def __contains__(self, block_hash: bytes) -> bool:
        return block_hash in self._nodes

    def get_node(self, block_hash: bytes) -> BlockNode | None:
        return self._nodes.get(block_hash)

    def get_block(self, block_hash: bytes) -> Block | None:
        node = self._nodes.get(block_hash)
        return node.block if node else None

    def get_block_by_height(self, height: int) -> Block | None:
        return self._active[height].block if 0 <= height <= self.height else None

    def is_in_active_chain(self, block_hash: bytes) -> bool:
        node = self._nodes.get(block_hash)
        return node is not None and self._on_active(node)

    def is_mature(self, outpoint: OutPoint, height: int) -> bool:
        """Можно ли тратить выход в блоке высоты ``height`` (для coinbase-выходов — зрелость)."""
        created = self._coinbase_height.get(outpoint)
        return created is None or height - created >= params.COINBASE_MATURITY

    def path_between(self, old_hash: bytes, new_hash: bytes) -> tuple[list[BlockNode], list[BlockNode]]:
        """Как перейти от вершины ``old_hash`` к ``new_hash``: (отключаемые блоки от вершины вниз,
        подключаемые блоки в хронологическом порядке)."""
        old, new = self._nodes[old_hash], self._nodes[new_hash]
        fork = self._fork_point(old, new)
        return self._path_to(old, fork), list(reversed(self._path_to(new, fork)))

    def is_orphan(self, block_hash: bytes) -> bool:
        return block_hash in self._orphans

    @property
    def orphan_count(self) -> int:
        return len(self._orphans)

    # ------------------------------------------------------------ добавление блока

    def add_block(self, block: Block) -> AddResult:
        """Принимает блок и записывает изменения в хранилище (если оно есть).

        Если запись в базу не удалась, цепь помечается сломанной: откройте её заново из базы."""
        if self._broken:
            raise st.StorageError("Состояние в памяти рассогласовано с базой: откройте цепь заново")
        try:
            return self._add_block(block)
        finally:
            self._flush()

    def _add_block(self, block: Block) -> AddResult:
        """Принимает блок. Бросает ``InvalidBlock`` для некорректных блоков.

        Возвращает статус (см. константы модуля). Если блок «разбудил» сирот, их результаты —
        в ``connected_orphans`` (ошибки сирот — в ``orphan_errors``, на них не бросается).
        """
        block.check_structure()                     # дёшево: до дорогого scrypt
        block_hash = block.hash                     # id — double SHA-256, дёшево
        known = self._nodes.get(block_hash)
        if known is not None:
            if not self._branch_valid(known):
                raise InvalidBlock(self._invalid_reason(known))
            return AddResult(DUPLICATE, block_hash, known.height)
        if block_hash in self._orphans:
            return AddResult(DUPLICATE, block_hash)
        consensus.check_proof_of_work(block.header)   # единственный scrypt на блок, после всех дешёвых проверок

        prev_hash = block.header.prev_hash
        if prev_hash == bytes(32):
            raise InvalidBlock("Второй генезис-блок недопустим")
        if prev_hash not in self._nodes:
            self._store_orphan(block_hash, block)
            return AddResult(ORPHAN, block_hash)

        try:
            result = self._accept(block, block_hash)
        except InvalidBlock:
            self._drop_orphans_of(block_hash)
            raise
        self._process_orphans(block_hash, result)
        return result

    # ------------------------------------------------------------ шаблон блока

    def next_block_context(self, timestamp: int | None = None) -> tuple[int, int, int]:
        """(высота, bits, метка времени) для следующего блока над текущей вершиной."""
        parent = self.tip
        height = parent.height + 1
        bits = self._expected_bits(parent)
        floor = consensus.median_time_past(self._recent_timestamps(parent)) + 1
        return height, bits, max(floor, self._time()) if timestamp is None else timestamp

    def create_block_template(
        self,
        miner_address: str,
        txs: Iterable[Transaction] = (),
        *,
        timestamp: int | None = None,
        message: bytes = b"",
    ) -> Block:
        """Блок над вершиной с coinbase на ``miner_address`` (награда + комиссии). Ещё не добыт.

        Транзакции проверяются на копии состояния; при ошибке бросается исключение.
        """
        txs = list(txs)
        height, bits, ts = self.next_block_context(timestamp)
        scratch, fees = self._utxo.copy(), 0
        for tx in txs:
            self._check_maturity(tx, height)
            undo = scratch.apply(tx)
            fees += sum(o.amount for _, o in undo.spent) - tx.total_output
        coinbase = make_coinbase(
            miner_address, consensus.block_reward(height) + fees, height, message=message, timestamp=ts
        )
        return Block.create(self.tip.hash, [coinbase, *txs], bits, timestamp=ts)

    # ------------------------------------------------------------ проверки по контексту

    def _recent_timestamps(self, node: BlockNode) -> list[int]:
        """Метки до ``MEDIAN_TIME_SPAN`` блоков, оканчивая ``node`` (хронологически)."""
        stamps = []
        while node is not None and len(stamps) < params.MEDIAN_TIME_SPAN:
            stamps.append(node.timestamp)
            node = node.parent
        return stamps[::-1]

    def _ancestor(self, node: BlockNode, height: int) -> BlockNode:
        while node.height > height:
            node = node.parent  # type: ignore[assignment]
        return node

    def _expected_bits(self, parent: BlockNode) -> int:
        return consensus.next_bits(
            parent.height + 1,
            parent.header.bits,
            lambda h: self._ancestor(parent, h).timestamp,
        )

    def _check_context(self, block: Block, parent: BlockNode) -> None:
        """Проверки относительно родителя, не требующие UTXO. Бросает ``InvalidBlock``."""
        if parent.invalid is not None or not self._branch_valid(parent):
            raise InvalidBlock("Родитель блока признан недействительным")
        height = parent.height + 1
        if block.height != height:
            raise InvalidBlock(f"Высота в coinbase ({block.height}) не равна {height}")
        expected = self._expected_bits(parent)
        if block.header.bits != expected:
            raise InvalidBlock(f"Неверные bits: {block.header.bits:#x}, ожидалось {expected:#x}")
        self._check_header_time(block.header, parent, height)

    def _check_header_time(self, header: BlockHeader, parent: BlockNode, height: int) -> None:
        consensus.check_timestamp(header.timestamp, self._recent_timestamps(parent), self._time())
        consensus.check_timewarp(height, header.timestamp, parent.timestamp)

    def _check_maturity(self, tx: Transaction, height: int) -> None:
        for inp in tx.inputs:
            created = self._coinbase_height.get(inp.outpoint)
            if created is not None and height - created < params.COINBASE_MATURITY:
                raise InvalidBlock(
                    f"Coinbase-выход {inp.outpoint} ещё не созрел "
                    f"({height - created} из {params.COINBASE_MATURITY})"
                )

    # ------------------------------------------------------------ принятие и выбор цепи

    def _accept(self, block: Block, block_hash: bytes) -> AddResult:
        parent = self._nodes[block.header.prev_hash]
        self._check_context(block, parent)

        node = BlockNode(
            block_hash, block, parent, parent.height + 1,
            parent.work + consensus.block_work(block.header.bits), self._next_seq(),
        )
        self._nodes[block_hash] = node
        self._journal.append(("node", node))
        self._candidates.discard(parent.hash)
        self._candidates.add(block_hash)

        old_tip = self.tip
        reorg = self._activate_best_chain()

        if node.invalid is not None or not self._branch_valid(node):
            raise InvalidBlock(self._invalid_reason(node))
        if self._on_active(node):
            plain_extension = reorg is None or (not reorg.disconnected and reorg.connected == [block_hash])
            status = EXTENDED if plain_extension and node.parent is old_tip else REORG
            return AddResult(status, block_hash, node.height, reorg if status == REORG else None)
        return AddResult(SIDE_BRANCH, block_hash, node.height)

    def _on_active(self, node: BlockNode) -> bool:
        return node.height < len(self._active) and self._active[node.height] is node

    def _branch_valid(self, node: BlockNode) -> bool:
        while not self._on_active(node):
            if node.invalid is not None:
                return False
            node = node.parent  # type: ignore[assignment]
        return True

    def _invalid_reason(self, node: BlockNode) -> str:
        while node is not None:
            if node.invalid is not None:
                return node.invalid
            node = node.parent  # type: ignore[assignment]
        return "Блок недействителен"

    def _best_candidate(self) -> BlockNode | None:
        best: BlockNode | None = None
        tip_work = self.tip.work
        for h in list(self._candidates):
            node = self._nodes[h]
            if node.work <= tip_work:
                continue
            if not self._branch_valid(node):
                self._candidates.discard(h)
                continue
            if best is None or (node.work, -node.seq) > (best.work, -best.seq):
                best = node
        return best

    def _activate_best_chain(self) -> Reorg | None:
        old_tip = self.tip
        while (target := self._best_candidate()) is not None:
            self._switch_to(target)
        new_tip = self.tip
        if new_tip is old_tip:
            return None
        fork = self._fork_point(old_tip, new_tip)
        return Reorg(
            [n.hash for n in self._path_to(old_tip, fork)],
            [n.hash for n in reversed(self._path_to(new_tip, fork))],
        )

    def _fork_point(self, a: BlockNode, b: BlockNode) -> BlockNode:
        while a is not b:
            if a.height >= b.height:
                a = a.parent  # type: ignore[assignment]
            else:
                b = b.parent  # type: ignore[assignment]
        return a

    @staticmethod
    def _path_to(node: BlockNode, ancestor: BlockNode) -> list[BlockNode]:
        """Узлы от ``node`` вниз до ``ancestor`` (не включая его)."""
        path = []
        while node is not ancestor:
            path.append(node)
            node = node.parent  # type: ignore[assignment]
        return path

    def _switch_to(self, target: BlockNode) -> bool:
        """Делает ``target`` вершиной активной цепи. При ошибке откатывает всё назад."""
        to_connect: list[BlockNode] = []
        node = target
        while not self._on_active(node):
            to_connect.append(node)
            node = node.parent  # type: ignore[assignment]
        fork = node
        to_connect.reverse()

        disconnected: list[BlockNode] = []
        while self.tip is not fork:
            disconnected.append(self._disconnect_tip())

        connected = 0
        for n in to_connect:
            try:
                self._connect(n)
            except InvalidBlock as e:
                n.invalid = str(e)
                self._journal.append(("invalid", n))
                self._candidates.discard(n.hash)
                if n.parent is not None:
                    self._candidates.add(n.parent.hash)
                while connected:
                    self._disconnect_tip()
                    connected -= 1
                for old in reversed(disconnected):
                    self._connect(old)   # ранее уже подключался — обязан пройти
                return False
            connected += 1
        return True

    # ------------------------------------------------------------ подключение / отключение

    def _connect(self, node: BlockNode) -> None:
        """Применяет транзакции блока к состоянию и делает его вершиной (атомарно)."""
        block, height = node.block, node.height
        undos: list[TxUndo] = []
        fees = 0
        try:
            for n, tx in enumerate(block.txs[1:], start=1):
                self._check_maturity(tx, height)
                undo = self._utxo.apply(tx)
                undos.append(undo)
                fees += sum(o.amount for _, o in undo.spent) - tx.total_output
            max_coinbase = consensus.block_reward(height) + fees
            undos.append(self._utxo.apply(block.coinbase, max_coinbase=max_coinbase))
        except (TransactionError, InvalidBlock) as e:
            for undo in reversed(undos):
                self._utxo.revert(undo)
            if isinstance(e, InvalidBlock):
                raise
            raise InvalidBlock(f"Транзакция в блоке {height}: {e}") from e

        for point, _ in block.coinbase.outpoints():
            self._coinbase_height[point] = height
        node.undo = undos
        self._active.append(node)
        self._journal.append(("connect", node, undos))

    def _disconnect_tip(self) -> BlockNode:
        node = self._active[-1]
        if node.parent is None:
            raise RuntimeError("Нельзя отключить генезис")
        undos = node.undo
        if undos is None and self._store is not None:
            data = self._store.load_undo(node.hash)
            if data is not None:
                undos = st.decode_undo(data, node.block)
        if undos is None:
            raise RuntimeError("Нет undo-данных для отключаемого блока")
        for undo in reversed(undos):
            self._utxo.revert(undo)
        for point, _ in node.block.coinbase.outpoints():
            self._coinbase_height.pop(point, None)
        node.undo = None
        self._active.pop()
        self._journal.append(("disconnect", node, undos))
        return node

    # ------------------------------------------------------------ сироты

    def _store_orphan(self, block_hash: bytes, block: Block) -> None:
        size = block.size
        if size > MAX_ORPHAN_BYTES:
            return
        self._orphans[block_hash] = block
        self._orphan_sizes[block_hash] = size
        self._orphan_bytes += size
        self._orphans_by_prev.setdefault(block.header.prev_hash, []).append(block_hash)
        while len(self._orphans) > MAX_ORPHAN_BLOCKS or self._orphan_bytes > MAX_ORPHAN_BYTES:
            old_hash = next(iter(self._orphans))
            old = self._pop_orphan(old_hash)
            self._forget_orphan_link(old_hash, old.header.prev_hash)

    def _pop_orphan(self, block_hash: bytes) -> Block:
        block = self._orphans.pop(block_hash)
        self._orphan_bytes -= self._orphan_sizes.pop(block_hash, 0)
        return block

    @property
    def orphan_bytes(self) -> int:
        return self._orphan_bytes

    def _forget_orphan_link(self, block_hash: bytes, prev_hash: bytes) -> None:
        siblings = self._orphans_by_prev.get(prev_hash, [])
        if block_hash in siblings:
            siblings.remove(block_hash)
        if not siblings:
            self._orphans_by_prev.pop(prev_hash, None)

    def _process_orphans(self, parent_hash: bytes, result: AddResult) -> None:
        queue = [parent_hash]
        while queue:
            current = queue.pop(0)
            for h in self._orphans_by_prev.pop(current, []):
                block = self._pop_orphan(h)
                try:
                    sub = self._accept(block, h)
                except InvalidBlock as e:
                    result.orphan_errors.append((h, str(e)))
                    self._drop_orphans_of(h)
                    continue
                result.connected_orphans.append(sub)
                queue.append(h)

    def _drop_orphans_of(self, block_hash: bytes) -> None:
        """Выбрасывает сирот, ожидавших недействительный блок (и их потомков)."""
        queue = [block_hash]
        while queue:
            for h in self._orphans_by_prev.pop(queue.pop(), []):
                if h in self._orphans:
                    self._pop_orphan(h)
                queue.append(h)

    # ------------------------------------------------------------ заголовки (для P2P)

    def locator(self) -> list[bytes]:
        """Локатор активной цепи: хеши от вершины с шагом, растущим вдвое (последний — генезис)."""
        hashes, step, height = [], 1, self.height
        while height > 0:
            hashes.append(self._active[height].hash)
            if len(hashes) >= 10:
                step *= 2
            height -= step
        hashes.append(self._active[0].hash)
        return hashes

    def headers_after(self, locator: list[bytes], stop: bytes = bytes(32),
                      limit: int = MAX_HEADERS_PER_REQUEST) -> list[BlockHeader]:
        """Заголовки активной цепи после первой общей точки локатора (до ``stop`` или ``limit``)."""
        start = 0
        for h in locator[:MAX_LOCATOR]:
            node = self._nodes.get(h)
            if node is not None and self._on_active(node):
                start = node.height
                break
        out: list[BlockHeader] = []
        for height in range(start + 1, min(self.height, start + limit) + 1):
            node = self._active[height]
            out.append(node.header)  # type: ignore[arg-type]
            if node.hash == stop:
                break
        return out

    def validate_headers(self, headers: list[BlockHeader]) -> tuple[list[bytes], int]:
        """Проверяет присланную цепочку заголовков без тел блоков и без UTXO.

        Первый заголовок обязан продолжать известный блок. Для каждого проверяются (от дешёвого к дорогому):
        версия, bits по правилу сложности, метка времени (MTP, будущее, time warp) и только затем PoW (scrypt).
        Возвращает (хеши заголовков, суммарная работа цепи до последнего). Бросает ``InvalidBlock``;
        ``KeyError`` — если первый заголовок продолжает неизвестный блок.
        """
        if not headers:
            return [], self.tip.work
        parent = self._nodes[headers[0].prev_hash]
        if parent.invalid is not None or not self._branch_valid(parent):
            raise InvalidBlock("Заголовки продолжают недействительный блок")
        base = parent.height
        stamps = self._recent_timestamps(parent)
        new_ts: list[int] = []
        prev_bits, prev_ts, prev_hash = parent.header.bits, parent.timestamp, parent.hash  # type: ignore[union-attr]
        work, hashes = parent.work, []

        def stamp_at(h: int) -> int:
            return self._ancestor(parent, h).timestamp if h <= base else new_ts[h - base - 1]

        for i, header in enumerate(headers):
            height = base + 1 + i
            if header.prev_hash != prev_hash:
                raise InvalidBlock("Заголовки не образуют цепочку")
            if header.version != params.BLOCK_VERSION:
                raise InvalidBlock("Неподдерживаемая версия блока")
            expected = consensus.next_bits(height, prev_bits, stamp_at)
            if header.bits != expected:
                raise InvalidBlock(f"Неверные bits в заголовке на высоте {height}")
            consensus.check_timestamp(header.timestamp, stamps, self._time())
            consensus.check_timewarp(height, header.timestamp, prev_ts)
            block_hash = header.hash
            consensus.check_proof_of_work(header)
            work += consensus.block_work(header.bits)
            hashes.append(block_hash)
            new_ts.append(header.timestamp)
            stamps = (stamps + [header.timestamp])[-params.MEDIAN_TIME_SPAN:]
            prev_bits, prev_ts, prev_hash = header.bits, header.timestamp, block_hash
        return hashes, work

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq
