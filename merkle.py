"""Дерево Меркла по txid.

Отличия от биткоина (намеренные, защищают от известных проблем):

* листья и внутренние узлы хешируются с разными префиксами (0x00 / 0x01) —
  внутренний узел нельзя выдать за лист;
* при нечётном числе узлов последний узел поднимается на уровень выше без
  дублирования. В биткоине дублирование позволяло получить два разных набора
  транзакций с одним корнем (CVE-2012-2459); здесь это невозможно.
"""

from __future__ import annotations

from typing import Sequence

import crypto_utils as cu

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def merkle_root(txids: Sequence[bytes]) -> bytes:
    """Корень дерева Меркла. Для пустого списка бросает ``ValueError``."""
    if not txids:
        raise ValueError("Нельзя построить дерево Меркла без транзакций")
    level = [cu.double_sha256(LEAF_PREFIX + t) for t in txids]
    while len(level) > 1:
        parent = [
            cu.double_sha256(NODE_PREFIX + level[i] + level[i + 1])
            for i in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            parent.append(level[-1])
        level = parent
    return level[0]
