"""Майнер как задача ноды: шаблон из mempool → перебор в отдельном потоке → ``Node.submit_block``.

Цепь и mempool трогаются только через ``Node._call``; поток перебора видит лишь свой блок и флаг остановки.
Перебор прерывается, если сменилась вершина цепи или пора обновить шаблон (новые транзакции).
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time

from block import InvalidBlock
from mempool import MempoolError
from miner import mine_block

log = logging.getLogger("arcoin.mining")

TEMPLATE_REFRESH = 60.0   # секунд: через столько шаблон пересобирается ради новых транзакций
WATCH_INTERVAL = 0.5      # как часто проверять, не сменилась ли вершина


class MinerTask:
    def __init__(self, node, address: str, message: bytes = b"arcoin") -> None:
        self.node = node
        self.address = address
        self.message = message
        self.blocks_found = 0
        self._task: asyncio.Task | None = None

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def start(self) -> None:
        if not self.running:
            self._task = asyncio.create_task(self._run())
            self._task.add_done_callback(self._log_crash)

    @staticmethod
    def _log_crash(task: asyncio.Task) -> None:
        if not task.cancelled() and task.exception() is not None:
            log.error("майнер остановлен из-за ошибки: %r", task.exception())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _run(self) -> None:
        node = self.node
        while True:
            if node.syncing:          # во время синхронизации майнить бессмысленно
                await asyncio.sleep(1)
                continue
            try:
                block = await node._call(lambda: node.mempool.create_block_template(self.address, message=self.message))
            except MempoolError as e:
                log.warning("шаблон блока не собран: %s", e)
                await asyncio.sleep(5)
                continue
            if await self._mine(block):
                try:
                    await node.submit_block(block)
                    self.blocks_found += 1
                    log.info("добыт блок высоты %s", block.height)
                except InvalidBlock as e:
                    log.warning("свой блок отклонён: %s", e)

    async def _mine(self, block) -> bool:
        """True, если блок добыт. Останавливается при смене вершины или устаревании шаблона."""
        stop = threading.Event()
        loop = asyncio.get_running_loop()
        work = loop.run_in_executor(None, lambda: mine_block(block, should_stop=stop.is_set))
        started = time.monotonic()
        try:
            while not work.done():
                await asyncio.wait({work}, timeout=WATCH_INTERVAL)
                if work.done():
                    break
                tip = await self.node._call(lambda: self.node.chain.tip_hash)
                if tip != block.header.prev_hash or time.monotonic() - started > TEMPLATE_REFRESH:
                    stop.set()
            return await work
        finally:
            stop.set()   # при отмене задачи поток перебора тоже остановится
