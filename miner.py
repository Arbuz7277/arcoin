"""Майнинг: перебор nonce, при исчерпании — смена extra_nonce в coinbase."""

from __future__ import annotations

import struct
import time
from typing import Callable

from block import Block, pow_hash
from consensus import bits_to_target, hash_to_int

NONCE_SPACE = 2**32
STOP_CHECK_MASK = 0x3F  # проверять should_stop раз в 64 попытки (~20 мс при scrypt)


def mine_block(
    block: Block,
    *,
    should_stop: Callable[[], bool] | None = None,
    update_time: bool = False,
) -> bool:
    """Подбирает ``header.nonce`` так, чтобы хеш удовлетворял ``header.bits``.

    Возвращает True, если блок добыт, и False, если ``should_stop()`` вернула True.
    Когда весь nonce перебран, увеличивается extra_nonce (меняются txid coinbase и корень
    Меркла) и перебор идёт заново; при ``update_time`` заодно обновляется метка времени.
    Блок меняется на месте.
    """
    header = block.header
    target = bits_to_target(header.bits)
    while True:
        prefix = header.to_bytes()[:-4]  # заголовок без nonce
        for nonce in range(NONCE_SPACE):
            if should_stop is not None and not nonce & STOP_CHECK_MASK and should_stop():
                return False
            if hash_to_int(pow_hash(prefix + struct.pack(">I", nonce))) <= target:
                header.nonce = nonce
                return True
        block.set_extra_nonce(block.extra_nonce + 1)
        if update_time:
            header.timestamp = max(header.timestamp, int(time.time()))
