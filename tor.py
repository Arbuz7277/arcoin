"""Tor для Arcoin: нода сама находит, при необходимости скачивает и запускает Tor — пользователю ничего знать не нужно.

Что получает нода:
* **исходящие** соединения через SOCKS5-порт Tor — к onion-нодам и (в режиме ``only``) ко всем пирам;
* **onion-адрес** самой ноды (hidden service v3): до неё можно достучаться без белого IP, проброса портов и NAT.
  Ключ службы лежит в ``<datadir>/tor-data/hs`` — пока папка цела, адрес не меняется. Эту папку нельзя никому отдавать
  (владелец ключа может выдавать себя за вашу ноду).

Порядок поиска (``TorManager.start``):
1. Бинарник Tor: свой скачанный (``<datadir>/tor-bundle``) → ``tor`` из PATH → Tor Browser в стандартных местах.
2. Нет бинарника и скачивание не запрещено → качаем Tor Expert Bundle с torproject.org (HTTPS, сверка SHA-256
   по файлу сумм с того же сайта). Подпись GPG не проверяется (нужен gpg) — см. DECISIONS.md.
3. Запускаем СВОЙ экземпляр Tor с отдельным DataDirectory (не мешает системному Tor / Tor Browser).
4. Ничего не вышло — ищем уже работающий Tor (SOCKS 127.0.0.1:9050 / 9150): тогда только исходящие, без onion-адреса.

Всё сетевое здесь — политика клиента, не консенсус.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import params
from onion import is_onion

log = logging.getLogger("arcoin.tor")

DIST_URLS = ("https://dist.torproject.org/torbrowser/", "https://archive.torproject.org/tor-package-archive/torbrowser/")
MAX_DOWNLOAD = 150 * 1024 * 1024
BOOTSTRAP_TIMEOUT = 240.0
EXTERNAL_SOCKS_PORTS = (9050, 9150)       # системный Tor / Tor Browser


@dataclass
class TorState:
    socks: tuple[str, int] | None = None     # куда подключаться как к SOCKS5
    onion: str | None = None                 # onion-адрес этой ноды (None — входящих через Tor нет)
    source: str = ""                         # "own" — свой экземпляр, "external" — чужой SOCKS
    note: str = ""                           # человекочитаемая причина, если Tor недоступен


# ------------------------------------------------------------------------------------------ поиск и скачивание

def _exe() -> str:
    return "tor.exe" if os.name == "nt" else "tor"


def _platform_tag() -> str | None:
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64",
            "i386": "i686", "i686": "i686", "x86": "i686"}.get(machine)
    if arch is None:
        return None
    if sys.platform.startswith("win"):
        return f"windows-{arch}" if arch in ("x86_64", "i686") else None
    if sys.platform == "darwin":
        return f"macos-{arch}" if arch in ("x86_64", "aarch64") else None
    if sys.platform.startswith("linux"):
        return f"linux-{arch}"
    return None


def _find_in_tree(root: Path, names: tuple[str, ...]) -> Path | None:
    if not root.is_dir():
        return None
    for dirpath, _dirs, files in os.walk(root):
        for n in names:
            if n in files:
                return Path(dirpath) / n
    return None


def find_tor_binary(datadir: Path) -> Path | None:
    """Свой скачанный Tor → PATH → Tor Browser. Возвращает путь к исполняемому файлу или None."""
    own = _find_in_tree(datadir / "tor-bundle", (_exe(),))
    if own:
        return own
    found = shutil.which("tor")
    if found:
        return Path(found)
    home = Path.home()
    candidates = [
        home / "Desktop/Tor Browser/Browser/TorBrowser/Tor/tor.exe",
        Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Tor Browser/Browser/TorBrowser/Tor/tor.exe",
        Path(os.environ.get("LOCALAPPDATA", str(home))) / "Tor Browser/Browser/TorBrowser/Tor/tor.exe",
        Path("/Applications/Tor Browser.app/Contents/MacOS/Tor/tor"),
        home / ".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Tor/tor",
        Path("/usr/bin/tor"), Path("/usr/local/bin/tor"), Path("/opt/homebrew/bin/tor"),
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    return None


def _http_get(url: str, limit: int = MAX_DOWNLOAD, timeout: float = 30.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "arcoin-tor-fetch"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:      # noqa: S310 — только https-адреса из DIST_URLS
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise OSError("слишком большой ответ")
    return data


def _safe_extract(archive: Path, dest: Path) -> None:
    dest = dest.resolve()
    with tarfile.open(archive, "r:gz") as tf:
        members = []
        for m in tf.getmembers():
            target = (dest / m.name).resolve()
            if not str(target).startswith(str(dest) + os.sep) and target != dest:
                raise OSError(f"небезопасный путь в архиве: {m.name}")
            if m.isfile() or m.isdir():
                members.append(m)       # ссылки/устройства пропускаем
        tf.extractall(dest, members=members)


def download_bundle(datadir: Path, progress: Callable[[str], None] = log.info) -> Path | None:
    """Скачивает Tor Expert Bundle в ``<datadir>/tor-bundle``. Блокирующая функция (вызывайте через ``to_thread``).

    Защита: только HTTPS с torproject.org; SHA-256 архива сверяется со строкой из ``sha256sums-signed-build.txt``
    той же версии; распаковка не выходит за целевую папку.
    """
    tag = _platform_tag()
    if tag is None:
        progress("Tor: для этой системы нет готовой сборки — установите Tor сами")
        return None
    last_error = "нет ответа"
    for base in DIST_URLS:
        try:
            listing = _http_get(base, limit=2_000_000).decode("utf-8", "replace")
            versions = sorted({tuple(int(x) for x in m.split(".")) for m in re.findall(r'href="(\d+\.\d+(?:\.\d+)?)/"', listing)},
                              reverse=True)[:3]
            for vt in versions:
                ver = ".".join(map(str, vt))
                name = f"tor-expert-bundle-{tag}-{ver}.tar.gz"
                try:
                    sums = _http_get(f"{base}{ver}/sha256sums-signed-build.txt", limit=200_000).decode("utf-8", "replace")
                except OSError:
                    continue
                want = next((line.split()[0].lower() for line in sums.splitlines()
                             if len(line.split()) == 2 and line.split()[1].lstrip("*") == name), None)
                if not want or not re.fullmatch(r"[0-9a-f]{64}", want):
                    continue
                progress(f"Tor: скачиваю {name} (один раз, ~15 МБ)…")
                blob = _http_get(f"{base}{ver}/{name}", timeout=120.0)
                if hashlib.sha256(blob).hexdigest() != want:
                    raise OSError("контрольная сумма не совпала — файл отвергнут")
                bundle = datadir / "tor-bundle"
                tmp_dir = Path(tempfile.mkdtemp(prefix="tor-", dir=datadir))
                try:
                    arc = tmp_dir / "bundle.tar.gz"
                    arc.write_bytes(blob)
                    out = tmp_dir / "x"
                    _safe_extract(arc, out)
                    if _find_in_tree(out, (_exe(),)) is None:
                        raise OSError("в архиве нет исполняемого файла tor")
                    if bundle.exists():
                        shutil.rmtree(bundle)
                    shutil.move(str(out), str(bundle))
                finally:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                binary = _find_in_tree(bundle, (_exe(),))
                if binary and os.name == "posix":
                    binary.chmod(0o755)
                progress("Tor: установлен")
                return binary
        except (OSError, ValueError, tarfile.TarError) as e:
            last_error = str(e)
            log.debug("скачивание Tor с %s: %s", base, e)
    progress(f"Tor: не удалось скачать ({last_error}). Можно установить Tor вручную (torproject.org) — нода его найдёт")
    return None


# ------------------------------------------------------------------------------------------ запуск

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def probe_socks(host: str, port: int, timeout: float = 3.0) -> bool:
    """Отвечает ли на ``host:port`` SOCKS5-прокси (приветствие без авторизации)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    try:
        writer.write(b"\x05\x01\x00")
        data = await asyncio.wait_for(reader.readexactly(2), timeout)
        return data == b"\x05\x00"
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        return False
    finally:
        writer.close()


class TorManager:
    """Находит/запускает Tor. ``start()`` не бросает исключений: итог — ``TorState`` (``socks is None`` — Tor недоступен)."""

    def __init__(self, datadir: Path, *, hs_local_port: int | None = None, hs_port: int = params.DEFAULT_PORT,
                 allow_download: bool = True, external_socks: tuple[str, int] | None = None,
                 bridges: tuple[str, ...] = (), progress: Callable[[str], None] = log.info) -> None:
        self.datadir = Path(datadir)
        self.hs_local_port, self.hs_port = hs_local_port, hs_port
        self.allow_download = allow_download
        self.external_socks = external_socks
        self.bridges = tuple(b.strip() for b in bridges if b.strip())
        self.progress = progress
        self.state = TorState()
        self._proc: asyncio.subprocess.Process | None = None

    # ---- публичное

    async def start(self) -> TorState:
        try:
            self.datadir.mkdir(parents=True, exist_ok=True)
            if self.external_socks:                       # явно указан чужой Tor: свой не запускаем
                return await self._use_external([self.external_socks], "указанный SOCKS-порт не отвечает")
            binary = find_tor_binary(self.datadir)
            if binary is None and self.allow_download:
                binary = await asyncio.to_thread(download_bundle, self.datadir, self.progress)
            fail_note = "Tor не найден (установите его с torproject.org или разрешите автоскачивание)"
            if binary is not None:
                state = await self._launch(binary)
                if state.socks:
                    self.state = state
                    return state
                fail_note = state.note
            return await self._use_external([("127.0.0.1", p) for p in EXTERNAL_SOCKS_PORTS], fail_note)
        except Exception as e:      # noqa: BLE001 — Tor необязателен, нода обязана жить без него
            log.exception("ошибка запуска Tor")
            self.state = TorState(note=f"ошибка: {e}")
            return self.state

    async def stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None or proc.returncode is not None:
            return
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), 8)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()

    # ---- внутреннее

    async def _use_external(self, candidates: list[tuple[str, int]], fail_note: str) -> TorState:
        for host, port in candidates:
            if await probe_socks(host, port):
                self.state = TorState(socks=(host, port), onion=None, source="external",
                                      note="используется уже запущенный Tor (только исходящие соединения)")
                return self.state
        self.state = TorState(note=fail_note)
        return self.state

    def _torrc(self, socks_port: int, data_dir: Path, binary: Path, *, pow_defense: bool) -> str:
        hs_dir = self.datadir / "tor-data" / "hs"
        lines = [
            f"DataDirectory {data_dir.as_posix()}",
            f"SocksPort 127.0.0.1:{socks_port} IsolateSOCKSAuth",
            "ControlPort 0", "AvoidDiskWrites 1", "ClientOnly 1", "SafeLogging 1",
            f"Log notice file {(self.datadir / 'tor.log').as_posix()}",
        ]
        if self.hs_local_port:
            hs_dir.parent.mkdir(parents=True, exist_ok=True)
            lines += [f"HiddenServiceDir {hs_dir.as_posix()}", "HiddenServiceVersion 3",
                      f"HiddenServicePort {self.hs_port} 127.0.0.1:{self.hs_local_port}",
                      "HiddenServiceMaxStreams 64"]
            if pow_defense:
                lines.append("HiddenServicePoWDefensesEnabled 1")
        if self.bridges:
            pt = _find_in_tree(binary.parent.parent if binary.parent.parent.exists() else binary.parent,
                               ("lyrebird.exe", "lyrebird", "obfs4proxy.exe", "obfs4proxy"))
            lines.append("UseBridges 1")
            if pt:
                lines.append(f"ClientTransportPlugin obfs4,meek_lite,webtunnel exec {pt.as_posix()}")
            lines += [f"Bridge {b}" for b in self.bridges]
        return "\n".join(lines) + "\n"

    async def _launch(self, binary: Path) -> TorState:
        data_dir = self.datadir / "tor-data" / "state"
        pow_defense, last_note = True, "неизвестная ошибка"
        for _attempt in range(3):
            data_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(data_dir.parent, 0o700)
                os.chmod(data_dir, 0o700)
            socks_port = _free_port()
            rc = self.datadir / "torrc"
            rc.write_text(self._torrc(socks_port, data_dir, binary, pow_defense=pow_defense), encoding="utf-8")
            logf = self.datadir / "tor.log"
            logf.write_text("", encoding="utf-8")
            kwargs: dict = {}
            if os.name == "nt":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            self.progress("Tor: запускаю (первый запуск занимает до минуты)…")
            self._proc = await asyncio.create_subprocess_exec(
                str(binary), "-f", str(rc), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL, cwd=str(binary.parent), **kwargs)
            percent, deadline = -1, asyncio.get_running_loop().time() + BOOTSTRAP_TIMEOUT
            text = ""
            while True:
                await asyncio.sleep(0.5)
                text = logf.read_text(encoding="utf-8", errors="replace") if logf.exists() else ""
                found = re.findall(r"Bootstrapped (\d+)%", text)
                if found and int(found[-1]) != percent:
                    percent = int(found[-1])
                    if percent in (10, 50, 80, 100):
                        self.progress(f"Tor: подключение {percent}%")
                if percent >= 100:
                    break
                if self._proc.returncode is not None:
                    break
                if asyncio.get_running_loop().time() > deadline:
                    break
            if percent >= 100 and self._proc.returncode is None:
                onion = await self._read_onion()
                note = "" if onion or not self.hs_local_port else "служба onion не поднялась (только исходящие)"
                return TorState(socks=("127.0.0.1", socks_port), onion=onion, source="own", note=note)
            await self.stop()
            low = text.lower()
            if "unknown option" in low and pow_defense and "powdefenses" in low:
                pow_defense = False            # старый Tor без защиты от перегрузки — повторяем без неё
                continue
            if "lock" in low and "data" in low:
                data_dir = self.datadir / "tor-data" / f"state-{os.getpid()}"     # прошлый Tor ещё держит папку
                continue
            errors = [ln for ln in text.splitlines() if "[err]" in ln]
            if errors:
                last_note = errors[-1].split("]", 1)[-1].strip()
            else:
                last_note = (f"сеть Tor не ответила за {int(BOOTSTRAP_TIMEOUT)} с (дошло до {max(percent, 0)}%); "
                             "возможно, она заблокирована — укажите мосты через --tor-bridge")
            break
        return TorState(note=last_note)

    async def _read_onion(self) -> str | None:
        f = self.datadir / "tor-data" / "hs" / "hostname"
        if not self.hs_local_port:
            return None
        for _ in range(40):
            if f.exists():
                host = f.read_text(encoding="utf-8").strip()
                if is_onion(host):
                    (self.datadir / "onion-address.txt").write_text(f"{host}:{self.hs_port}\n", encoding="utf-8")
                    return host
            await asyncio.sleep(0.5)
        return None


def describe(state: TorState, port: int) -> str:
    """Короткий текст для пользователя."""
    if state.socks is None:
        return f"Tor недоступен: {state.note}. Нода работает без него."
    if state.onion:
        return f"Tor готов. Ваш onion-адрес: {state.onion}:{port} (друзьям: --connect {state.onion}:{port})"
    return "Tor готов (только исходящие соединения" + (f"; {state.note}" if state.note else "") + ")"


__all__ = ["TorManager", "TorState", "find_tor_binary", "download_bundle", "probe_socks", "describe"]
