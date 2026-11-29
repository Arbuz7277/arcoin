"""Общие помощники для бинарной (де)сериализации."""

from __future__ import annotations

import struct


def pack_blob(data: bytes, length_fmt: str) -> bytes:
    """Байты с префиксом длины (``>B`` или ``>I``)."""
    return struct.pack(length_fmt, len(data)) + data


class ByteReader:
    """Последовательный читатель байтов. Нехватка данных -> ``ValueError``."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    @property
    def at_end(self) -> bool:
        return self._pos == len(self._data)

    def read(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ValueError("Неожиданный конец данных")
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def unpack(self, fmt: str) -> tuple:
        return struct.unpack(fmt, self.read(struct.calcsize(fmt)))

    def blob(self, length_fmt: str) -> bytes:
        return self.read(self.unpack(length_fmt)[0])
