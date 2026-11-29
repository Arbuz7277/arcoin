"""Защита P2P от злоупотреблений: ограничители скорости, баны, таблица адресов.

* ``TokenBucket`` — ограничитель скорости (сообщения/байты).
* ``BanList`` — баны по IP с истечением и сохранением в JSON; размер ограничен.
* ``AddrManager`` — таблица известных адресов с защитой от отравления (лимит на источник, на группу /16, на размер)
  и выбором исходящих соединений с разнообразием по группам (защита от eclipse-атаки).

Всё здесь — политика ноды, не консенсус. Время передаётся функцией ``now`` (для тестов).
"""

from __future__ import annotations

import ipaddress
import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from onion import is_onion

Clock = Callable[[], float]


def group_of(host: str) -> str:
    """Группа адреса для диверсификации: IPv4 — /16, IPv6 — /32. Нераспознанное — как есть."""
    if is_onion(host):
        return host          # у onion нет сетевой географии: каждая служба — своя группа (см. DECISIONS.md, Tor)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    prefix = 16 if ip.version == 4 else 32
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False).network_address)


def is_routable(host: str) -> bool:
    """Годится ли адрес для обмена по сети (не loopback/приватный/служебный). Верный onion v3 годится всегда."""
    if is_onion(host):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global


class TokenBucket:
    """Ведро токенов: ``rate`` токенов/с, ёмкость ``capacity``."""

    def __init__(self, rate: float, capacity: float, now: Clock = time.monotonic) -> None:
        self.rate, self.capacity, self._now = rate, capacity, now
        self.tokens = capacity
        self._stamp = now()

    def _refill(self) -> None:
        t = self._now()
        self.tokens = min(self.capacity, self.tokens + (t - self._stamp) * self.rate)
        self._stamp = t

    def take(self, cost: float = 1.0) -> bool:
        """Списывает токены, если хватает; иначе False (и ничего не списывает)."""
        self._refill()
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False

    def wait_time(self, cost: float) -> float:
        """Сколько секунд ждать, чтобы накопилось ``cost`` токенов (0, если уже хватает)."""
        self._refill()
        return max(0.0, (cost - self.tokens) / self.rate) if self.rate > 0 else float("inf")

    def drain(self, cost: float) -> None:
        """Списывает токены безусловно (баланс может уйти в минус — это «долг» по скорости)."""
        self._refill()
        self.tokens -= cost


class BanList:
    """Баны по IP на время. Максимум ``max_entries`` записей (старейшие вытесняются)."""

    def __init__(self, *, now: Callable[[], float] = time.time, max_entries: int = 10_000,
                 whitelist: frozenset[str] = frozenset()) -> None:
        self._now = now
        self.max_entries = max_entries
        self.whitelist = whitelist
        self._until: dict[str, float] = {}

    def ban(self, host: str, seconds: float) -> bool:
        if host in self.whitelist:
            return False
        self._until[host] = self._now() + seconds
        while len(self._until) > self.max_entries:
            oldest = min(self._until, key=self._until.get)  # type: ignore[arg-type]
            del self._until[oldest]
        return True

    def is_banned(self, host: str) -> bool:
        until = self._until.get(host)
        if until is None:
            return False
        if until <= self._now():
            del self._until[host]
            return False
        return True

    def unban(self, host: str) -> None:
        self._until.pop(host, None)

    def sweep(self) -> None:
        now = self._now()
        for host in [h for h, t in self._until.items() if t <= now]:
            del self._until[host]

    def __len__(self) -> int:
        return len(self._until)

    def save(self, path: str | Path) -> None:
        self.sweep()
        Path(path).write_text(json.dumps(self._until), encoding="utf-8")

    def load(self, path: str | Path) -> None:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            self._until = {str(h): float(t) for h, t in data.items()}
        except (OSError, ValueError, AttributeError):
            self._until = {}
        self.sweep()


@dataclass
class AddrInfo:
    host: str
    port: int
    last_seen: int                  # заявленное источником время (ограничено сверху «сейчас»)
    source: str                     # группа источника, от которого узнали адрес
    attempts: int = 0
    last_try: float = 0.0
    last_success: float = 0.0
    sources: set = field(default_factory=set)

    @property
    def key(self) -> tuple[str, int]:
        return self.host, self.port


class AddrManager:
    """Таблица адресов. Против отравления: лимит записей на источник и на группу, общий потолок,
    время из чужих сообщений ограничивается сверху. Против eclipse: ``select`` не берёт адреса из групп,
    к которым мы уже подключены, и предпочитает проверенные (были успешные соединения)."""

    def __init__(self, *, max_size: int = 2000, max_per_source: int = 100, max_per_group: int = 32,
                 allow_private: bool = False, now: Callable[[], float] = time.time,
                 rng: random.Random | None = None) -> None:
        self.max_size, self.max_per_source, self.max_per_group = max_size, max_per_source, max_per_group
        self.allow_private = allow_private
        self._now = now
        self._rng = rng or random.Random()
        self._table: dict[tuple[str, int], AddrInfo] = {}

    def __len__(self) -> int:
        return len(self._table)

    def __contains__(self, key: tuple[str, int]) -> bool:
        return key in self._table

    def get(self, key: tuple[str, int]) -> AddrInfo | None:
        return self._table.get(key)

    def _count(self, attr: str, value: str) -> int:
        if attr == "group":
            return sum(1 for a in self._table.values() if group_of(a.host) == value)
        return sum(1 for a in self._table.values() if a.source == value)

    def add(self, host: str, port: int, last_seen: int, source: str = "local") -> bool:
        """Добавляет/обновляет адрес. False — отвергнут политикой."""
        if not 0 < port < 65536:
            return False
        if not is_onion(host):
            if not self.allow_private and not is_routable(host):
                return False
            try:
                ipaddress.ip_address(host)
            except ValueError:
                return False
        now = int(self._now())
        if last_seen > now + 600 or last_seen <= 0:      # время из будущего/нулевое — не доверяем
            last_seen = now - 5 * 86400
        key = (host, port)
        info = self._table.get(key)
        if info is not None:
            info.last_seen = max(info.last_seen, min(last_seen, now))
            info.sources.add(source)
            return True
        if source != "local" and self._count("source", source) >= self.max_per_source:
            return False
        if self._count("group", group_of(host)) >= self.max_per_group:
            return False
        if len(self._table) >= self.max_size and not self._evict():
            return False
        self._table[key] = AddrInfo(host, port, min(last_seen, now), source, sources={source})
        return True

    def _evict(self) -> bool:
        """Выбрасывает самую «плохую» запись: непроверенную с давним last_seen из самой большой группы."""
        groups: dict[str, int] = {}
        for a in self._table.values():
            groups[group_of(a.host)] = groups.get(group_of(a.host), 0) + 1
        biggest = max(groups, key=groups.get)  # type: ignore[arg-type]
        pool = [a for a in self._table.values() if group_of(a.host) == biggest and a.last_success == 0]
        if not pool:
            return False
        victim = min(pool, key=lambda a: a.last_seen)
        del self._table[victim.key]
        return True

    def mark_attempt(self, host: str, port: int) -> None:
        info = self._table.get((host, port))
        if info:
            info.attempts += 1
            info.last_try = self._now()

    def mark_success(self, host: str, port: int) -> None:
        info = self._table.get((host, port))
        if info:
            info.last_success = self._now()
            info.attempts = 0

    def remove(self, host: str, port: int) -> None:
        self._table.pop((host, port), None)

    def select(self, exclude_groups: set[str], exclude_keys: set[tuple[str, int]] = frozenset(),  # type: ignore[assignment]
               *, retry_after: float = 600.0, onion_ok: bool = True) -> AddrInfo | None:
        """Адрес для исходящего соединения: не из занятых групп, давно не пробованный; проверенные — в приоритете."""
        now = self._now()
        candidates = [
            a for a in self._table.values()
            if group_of(a.host) not in exclude_groups and a.key not in exclude_keys
            and now - a.last_try >= retry_after * min(a.attempts, 8) ** 1
            and a.attempts < 20 and (onion_ok or not is_onion(a.host))
        ]
        if not candidates:
            return None
        tried = [a for a in candidates if a.last_success > 0]
        pool = tried if tried and self._rng.random() < 0.5 else candidates
        return self._rng.choice(pool)

    def sample(self, limit: int = 1000) -> list[AddrInfo]:
        """Случайная выборка адресов для ответа на getaddr (свежие — 30 суток)."""
        horizon = self._now() - 30 * 86400
        fresh = [a for a in self._table.values() if a.last_seen >= horizon]
        self._rng.shuffle(fresh)
        return fresh[:limit]

    def save(self, path: str | Path) -> None:
        rows = [[a.host, a.port, a.last_seen, a.source, a.last_success] for a in self._table.values()]
        Path(path).write_text(json.dumps(rows), encoding="utf-8")

    def load(self, path: str | Path) -> None:
        try:
            rows = json.loads(Path(path).read_text(encoding="utf-8"))
            for host, port, last_seen, source, success in rows:
                if self.add(str(host), int(port), int(last_seen), str(source)):
                    self._table[(host, int(port))].last_success = float(success)
        except (OSError, ValueError, TypeError):
            pass
