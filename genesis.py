"""Генезис-блок.

Его coinbase платит на «сжигаемый» адрес (hash160 из нулей) — потратить эти монеты
невозможно, как и в биткоине. Генезис не должен попадать в набор UTXO.
"""

from __future__ import annotations

import crypto_utils as cu
import params
from block import Block, BlockHeader, make_coinbase
from merkle import merkle_root

GENESIS_ADDRESS = cu.b58check_encode(bytes(cu.HASH160_SIZE))


def make_genesis_block(nonce: int = params.GENESIS_NONCE) -> Block:
    coinbase = make_coinbase(
        GENESIS_ADDRESS,
        params.INITIAL_REWARD,
        height=0,
        message=params.GENESIS_MESSAGE,
        timestamp=params.GENESIS_TIMESTAMP,
    )
    header = BlockHeader(
        prev_hash=bytes(32),
        merkle_root=merkle_root([coinbase.txid]),
        timestamp=params.GENESIS_TIMESTAMP,
        bits=params.GENESIS_BITS,
        nonce=nonce,
    )
    return Block(header, [coinbase])


def mine_genesis() -> int:
    """Ищет nonce для генезиса (запускать при смене параметров генезиса)."""
    from miner import mine_block

    block = make_genesis_block(nonce=0)
    mine_block(block)
    return block.header.nonce


if __name__ == "__main__":
    import time

    started = time.time()
    nonce = mine_genesis()
    genesis = make_genesis_block(nonce)
    print(f"GENESIS_NONCE = {nonce}")
    print(f"hash          = {genesis.hash_hex}")
    print(f"время поиска  = {time.time() - started:.1f} с")
