import crypto_utils as cu
import params
from amount import COIN
from block import Block, make_coinbase
from transactions import OutPoint, Transaction, TxInput, TxOutput, address_of

TS = 1_700_000_000
KEY = cu.private_key_from_raw(bytes([7]) * 32)
KEY2 = cu.private_key_from_raw(bytes([8]) * 32)
ADDR = address_of(KEY)
ADDR2 = address_of(KEY2)
EASY_BITS = params.GENESIS_BITS


def coinbase(height=1, **kw):
    kw.setdefault("timestamp", TS)
    return make_coinbase(ADDR, 10 * COIN, height, **kw)


def spend_tx(n=0):
    """Подписанная транзакция (структурно корректная; UTXO не проверяется)."""
    tx = Transaction([TxInput(OutPoint(bytes([n + 1]) * 32, 0))], [TxOutput(COIN, ADDR2)], timestamp=TS)
    tx.sign(KEY)
    return tx


def make_block(n_spends=2, height=1, bits=EASY_BITS, prev=bytes(32)):
    txs = [coinbase(height)] + [spend_tx(i) for i in range(n_spends)]
    return Block.create(prev, txs, bits, timestamp=TS)
