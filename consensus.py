"""Правила консенсуса, не требующие хранилища: PoW, сложность, награда, время.

PoW-хеш заголовка (scrypt, см. block.pow_hash; id блока — отдельный быстрый double SHA-256) трактуется как 256-битное число big-endian (в биткоине — little-endian;
здесь проще и нагляднее: чем больше ведущих нулей в hex PoW-хеша, тем «тяжелее» блок).
"""

from __future__ import annotations

import time
from typing import Callable, Sequence

import params
from block import BlockHeader, InvalidBlock

class FutureBlock(InvalidBlock):
    """Метка времени блока опережает часы ноды. Зависит от часов, поэтому честный пир не наказывается."""


# --- «компактная» запись цели (nBits, как в биткоине) -----------------------

def bits_to_target(bits: int) -> int:
    """bits (экспонента 1 байт + мантисса 3 байта) -> целевое число."""
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Отрицательная цель в bits")
    target = mantissa >> (8 * (3 - exponent)) if exponent <= 3 else mantissa << (8 * (exponent - 3))
    if target >= 2**256:
        raise ValueError("Цель не помещается в 256 бит")
    return target


def target_to_bits(target: int) -> int:
    """Целевое число -> bits (с потерей точности до 3 байт мантиссы, как в биткоине)."""
    if target <= 0:
        raise ValueError("Цель должна быть положительной")
    size = (target.bit_length() + 7) // 8
    compact = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if compact & 0x00800000:  # старший бит мантиссы зарезервирован под знак
        compact >>= 8
        size += 1
    return compact | (size << 24)


POW_LIMIT = bits_to_target(params.POW_LIMIT_BITS)


def block_work(bits: int) -> int:
    """Ожидаемое число хешей для блока с данной целью (для выбора лучшей цепи)."""
    return 2**256 // (bits_to_target(bits) + 1)


# --- Proof-of-Work ------------------------------------------------------------

def hash_to_int(block_hash: bytes) -> int:
    return int.from_bytes(block_hash, "big")


def meets_target(header: BlockHeader) -> bool:
    """PoW-хеш заголовка <= цели из его собственных bits (без проверки допустимости bits)."""
    return hash_to_int(header.pow_hash) <= bits_to_target(header.bits)


def check_proof_of_work(header: BlockHeader, pow_hash: bytes | None = None) -> None:
    """Полная проверка PoW. Бросает ``InvalidBlock``.

    ``pow_hash`` — уже посчитанный PoW-хеш (scrypt дорогой: не считайте дважды).
    """
    try:
        target = bits_to_target(header.bits)
    except ValueError as e:
        raise InvalidBlock(f"Некорректные bits: {e}") from e
    if not 0 < target <= POW_LIMIT:
        raise InvalidBlock("Цель вне допустимого диапазона")
    if hash_to_int(header.pow_hash if pow_hash is None else pow_hash) > target:
        raise InvalidBlock("Хеш не удовлетворяет целевой сложности")


# --- пересчёт сложности ---------------------------------------------------------

def is_retarget_height(height: int) -> bool:
    return height > 0 and height % params.RETARGET_INTERVAL == 0


def retarget(prev_bits: int, actual_timespan: int) -> int:
    """Новые bits по фактическому времени последнего периода.

    Период из ``RETARGET_INTERVAL`` блоков содержит ``RETARGET_INTERVAL - 1`` промежутков
    между метками времени — ровно столько и ожидаем (в биткоине здесь известная
    ошибка на единицу: ожидают 2016 промежутков, а измеряют 2015).
    """
    expected = (params.RETARGET_INTERVAL - 1) * params.TARGET_BLOCK_TIME
    factor = params.MAX_RETARGET_FACTOR
    timespan = min(max(actual_timespan, expected // factor), expected * factor)
    new_target = min(bits_to_target(prev_bits) * timespan // expected, POW_LIMIT)
    return target_to_bits(new_target)


def next_bits(height: int, prev_bits: int, get_timestamp: Callable[[int], int]) -> int:
    """bits для блока высоты ``height`` на ветке, где ``get_timestamp(h)`` — метка блока h.

    Вне высот пересчёта возвращает ``prev_bits`` без обращения к ``get_timestamp``.
    """
    if not is_retarget_height(height):
        return prev_bits
    first = get_timestamp(height - params.RETARGET_INTERVAL)
    last = get_timestamp(height - 1)
    return retarget(prev_bits, last - first)


# --- награда ----------------------------------------------------------------

def block_reward(height: int) -> int:
    """Субсидия за блок без комиссий (уменьшается вдвое каждые HALVING_INTERVAL блоков)."""
    if height < 0:
        raise ValueError("height не может быть отрицательной")
    return params.INITIAL_REWARD >> (height // params.HALVING_INTERVAL)


# --- время ----------------------------------------------------------------------

def median_time_past(timestamps: Sequence[int]) -> int:
    """Медиана меток последних блоков (передайте до ``MEDIAN_TIME_SPAN`` штук)."""
    if not timestamps:
        raise ValueError("Нужна хотя бы одна метка времени")
    recent = sorted(timestamps[-params.MEDIAN_TIME_SPAN :])
    return recent[len(recent) // 2]


def check_timestamp(
    timestamp: int, prev_timestamps: Sequence[int], now: int | None = None
) -> None:
    """Метка блока должна быть больше MTP предков и не дальше MAX_FUTURE_DRIFT от ``now``."""
    now = int(time.time()) if now is None else now
    if prev_timestamps and timestamp <= median_time_past(prev_timestamps):
        raise InvalidBlock("Метка времени не больше медианы предыдущих блоков")
    if timestamp > now + params.MAX_FUTURE_DRIFT:
        raise FutureBlock("Метка времени слишком далеко в будущем")


def check_timewarp(height: int, timestamp: int, parent_timestamp: int) -> None:
    """Защита от time warp: на высотах пересчёта метка не может быть раньше родителя больше чем на MAX_TIMEWARP."""
    if is_retarget_height(height) and timestamp < parent_timestamp - params.MAX_TIMEWARP:
        raise InvalidBlock("Time warp: первый блок периода слишком сильно отстаёт от предыдущего по времени")
