"""HD-кошелёк: одна мнемоническая фраза (BIP39, 24 слова) → неограниченно адресов Ed25519.

* Деривация — SLIP-0010 для Ed25519 (только hardened-ветви), путь ``m/44'/ARC_COIN_TYPE'/0'/0'/i'``.
  Фраза → seed по BIP39 (PBKDF2, без доп. пароля). Один и тот же набор слов всегда даёт одни и те же адреса.
* Файл ``wallet.json`` ВСЕГДА зашифрован паролем (scrypt + ChaCha20-Poly1305); внутри — фраза и число выданных адресов.
  Пароль защищает только файл; сама фраза — полный доступ к монетам, её хранят отдельно и офлайн.
* **Блокировка (v0.9.0).** Кошелёк может быть заблокирован: в памяти остаются только публичные адреса, а фраза, seed и
  приватные ключи стёрты. Подписывать и выдавать новые адреса можно только в разблокированном состоянии
  (``unlock(пароль, timeout)`` — автоматическая блокировка по таймеру, как ``walletpassphrase`` в Bitcoin Core).
  Пароль в памяти не хранится: после разблокировки держится только производный ключ файла.
* Тратятся только подтверждённые, зрелые выходы, не занятые в mempool; сдача — на адрес первого входа.
* ``balances()`` разделяет баланс на зрелый (можно тратить), незрелый (coinbase младше ``COINBASE_MATURITY`` блоков)
  и ожидающий (транзакции в mempool).
* Кошелёк не трогает цепь сам: ему передают ``chain`` и ``mempool`` (из рабочего потока ноды).
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from mnemonic import Mnemonic

import crypto_utils as cu
import params
from transactions import InsufficientFunds, OutPoint, Transaction, TxInput, TxOutput, address_of

FORMAT_VERSION = 2
KDF_N = 2**17             # стоимость scrypt для НОВЫХ записей (128 МиБ памяти); старые файлы с меньшим N обновляются при разблокировке
MIN_KDF_N = 2**10         # нижняя/верхняя границы N из файла: защита от подсунутых параметров (DoS памятью/временем)
MAX_KDF_N = 2**20
MIN_PASSWORD = 12
MIN_DISTINCT_CHARS = 5    # «aaaaaaaaaaaa» и подобное не принимается
ARC_COIN_TYPE = 7777      # номер монеты в пути деривации (не зарегистрирован в SLIP-0044 — выбран произвольно)
HARDENED = 0x80000000
RESTORE_COUNT = 100       # сколько адресов выдаётся при восстановлении по умолчанию (v0.10.0: было 20)
SCAN_GAP = 20             # rescan: сколько подряд пустых адресов за последним использованным считаем концом списка
MAX_SCAN_ADDRESSES = 5000
MAX_UNLOCK_SECONDS = 3600
DEFAULT_UNLOCK_SECONDS = 300
MAX_FAILED_UNLOCKS = 5    # подряд неверных паролей до паузы
LOCKOUT_SECONDS = 60      # пауза удваивается с каждой следующей серией
_WORDS = Mnemonic("english")


class WalletError(Exception):
    """Ошибка кошелька (неверный пароль, повреждённый файл, плохая фраза)."""


class WrongPassword(WalletError):
    """Пароль не подошёл к файлу."""


class WalletLocked(WalletError):
    """Операция требует разблокированного кошелька."""


def _kdf(password: str, salt: bytes, n: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=8, p=1).derive(password.encode())


def check_password(password: str | None) -> str:
    if not password or len(password) < MIN_PASSWORD:
        raise WalletError(f"Нужен пароль не короче {MIN_PASSWORD} символов")
    if len(set(password)) < MIN_DISTINCT_CHARS:
        raise WalletError(f"Слишком простой пароль: нужно хотя бы {MIN_DISTINCT_CHARS} разных символов")
    return password


def _check_kdf_n(n) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or not MIN_KDF_N <= n <= MAX_KDF_N or n & (n - 1):
        raise WalletError("Файл кошелька повреждён: недопустимый параметр scrypt")
    return n


def slip10_master(seed: bytes) -> tuple[bytes, bytes]:
    i = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    return i[:32], i[32:]


def slip10_child(key: bytes, chain: bytes, index: int) -> tuple[bytes, bytes]:
    """Дочерний ключ SLIP-0010; Ed25519 допускает только hardened-индексы."""
    i = hmac.new(chain, b"\x00" + key + struct.pack(">I", index | HARDENED), hashlib.sha512).digest()
    return i[:32], i[32:]


def _derive_from_seed(seed: bytes, index: int) -> Ed25519PrivateKey:
    key, chain = slip10_master(seed)
    for step in (44, ARC_COIN_TYPE, 0, 0, index):
        key, chain = slip10_child(key, chain, step)
    return cu.private_key_from_raw(key)


def derive_key(mnemonic: str, index: int) -> Ed25519PrivateKey:
    return _derive_from_seed(_WORDS.to_seed(mnemonic), index)


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def secure_file_permissions(path: Path) -> bool:
    """Закрывает файл от группы и остальных (posix). Возвращает True, если права пришлось исправить."""
    if os.name != "posix" or not path.exists():
        return False
    if path.stat().st_mode & 0o077:
        os.chmod(path, 0o600)
        return True
    return False


class Wallet:
    """Кошелёк. Состояния: *разблокирован* (есть фраза и ключи) и *заблокирован* (только адреса).

    ``create``/``restore``/``load`` возвращают разблокированный кошелёк; вызовите ``lock()``, когда подпись не нужна.
    """

    def __init__(self, path: str | Path, mnemonic: str, file_key: bytes, salt: bytes, kdf_n: int,
                 count: int = 1, *, clock=time.monotonic) -> None:
        self.path = Path(path)
        self._clock = clock
        self._addresses: list[str] = []
        self._mnemonic: str | None = mnemonic
        self._seed: bytes | None = _WORDS.to_seed(mnemonic)
        self._keys: dict[str, Ed25519PrivateKey] = {}
        self._file_key, self._salt, self._kdf_n = file_key, salt, kdf_n
        self._unlock_deadline: float | None = None     # None — без срока (пока не вызовут lock)
        self._failed = 0
        self._blocked_until = 0.0
        self._lockouts = 0
        for _ in range(count):
            self._derive_next()

    @classmethod
    def _new(cls, path, mnemonic: str, password: str, count: int = 1) -> Wallet:
        salt = os.urandom(16)
        return cls(path, mnemonic, _kdf(check_password(password), salt, KDF_N), salt, KDF_N, count)

    def _derive_next(self) -> str:
        self._require_unlocked()
        k = _derive_from_seed(self._seed, len(self._addresses))
        addr = address_of(k)
        self._addresses.append(addr)
        self._keys[addr] = k
        return addr

    # ------------------------------------------------------------ блокировка

    @property
    def is_locked(self) -> bool:
        self.tick()
        return self._seed is None

    @property
    def unlock_seconds_left(self) -> float | None:
        """Сколько секунд осталось до автоблокировки (None — заблокирован или срока нет)."""
        if self._seed is None or self._unlock_deadline is None:
            return None
        return max(0.0, self._unlock_deadline - self._clock())

    def set_unlock_timeout(self, seconds: float) -> None:
        """Назначает (или продлевает) срок автоблокировки уже разблокированного кошелька."""
        self._require_unlocked()
        if not 0 < seconds <= MAX_UNLOCK_SECONDS:
            raise ValueError(f"срок: от 1 до {MAX_UNLOCK_SECONDS} секунд")
        self._unlock_deadline = self._clock() + seconds

    def tick(self) -> None:
        """Блокирует кошелёк, если вышел срок разблокировки (вызывается лениво и по таймеру ноды)."""
        if self._seed is not None and self._unlock_deadline is not None and self._clock() >= self._unlock_deadline:
            self.lock()

    def _require_unlocked(self) -> None:
        self.tick()
        if self._seed is None:
            raise WalletLocked("Кошелёк заблокирован: сначала разблокируйте (walletpassphrase / команда unlock)")

    def lock(self) -> None:
        """Стирает из памяти фразу, seed, ключи и ключ файла (насколько это возможно в Python)."""
        self._mnemonic = self._seed = self._file_key = None
        self._keys = {}
        self._unlock_deadline = None

    def unlock(self, password: str, timeout: float | None = DEFAULT_UNLOCK_SECONDS) -> None:
        """Разблокирует кошелёк на ``timeout`` секунд (None — до явного ``lock()``).

        Неверный пароль считается: после ``MAX_FAILED_UNLOCKS`` подряд — пауза, растущая вдвое с каждой серией.
        Старый файл со слабым scrypt при успешной разблокировке перезаписывается с текущим ``KDF_N``.
        """
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= MAX_UNLOCK_SECONDS:
                raise ValueError(f"timeout: от 1 до {MAX_UNLOCK_SECONDS} секунд")
        now = self._clock()
        if now < self._blocked_until:
            raise WalletError(f"Слишком много неверных паролей: подождите {int(self._blocked_until - now) + 1} с")
        try:
            doc, key, inner = _read_file(self.path, password)
        except WrongPassword:
            self._failed += 1
            if self._failed >= MAX_FAILED_UNLOCKS:
                self._blocked_until = self._clock() + LOCKOUT_SECONDS * 2 ** self._lockouts
                self._lockouts += 1
                self._failed = 0
            raise
        self._failed = self._lockouts = 0
        phrase, count = inner["mnemonic"], inner["count"]
        self._mnemonic, self._seed = phrase, _WORDS.to_seed(phrase)
        self._file_key, self._salt, self._kdf_n = key, bytes.fromhex(doc["salt"]), doc["n"]
        self._keys = {}
        self._addresses_check(count)
        self._unlock_deadline = None if timeout is None else self._clock() + timeout
        if self._kdf_n < KDF_N:
            self._salt = os.urandom(16)
            self._file_key, self._kdf_n = _kdf(password, self._salt, KDF_N), KDF_N
            self.save()

    def _addresses_check(self, count: int) -> None:
        """Восстанавливает ключи уже известных адресов и сверяет их; добирает адреса, если в файле их больше."""
        for i in range(count):
            k = _derive_from_seed(self._seed, i)
            addr = address_of(k)
            if i < len(self._addresses) and self._addresses[i] != addr:
                self.lock()
                raise WalletError("Файл кошелька не совпадает с загруженным ранее (другая фраза)")
            if i >= len(self._addresses):
                self._addresses.append(addr)
            self._keys[addr] = k

    # ------------------------------------------------------------------ файл

    @classmethod
    def create(cls, path: str | Path, password: str) -> tuple[Wallet, str]:
        """Новый кошелёк. Возвращает (кошелёк, фраза): фразу покажите владельцу ОДИН раз."""
        if Path(path).exists():
            raise WalletError(f"Файл кошелька уже существует: {path}")
        phrase = _WORDS.generate(256)
        w = cls._new(path, phrase, password)
        w.save()
        return w, phrase

    @classmethod
    def restore(cls, path: str | Path, phrase: str, password: str, count: int = RESTORE_COUNT) -> Wallet:
        """Восстановление по фразе: заново выдаёт первые ``count`` адресов (тех же, что были)."""
        if Path(path).exists():
            raise WalletError(f"Файл кошелька уже существует: {path}")
        phrase = check_phrase(phrase)
        if count < 1:
            raise ValueError("count >= 1")
        w = cls._new(path, phrase, password, count)
        w.save()
        return w

    @classmethod
    def load(cls, path: str | Path, password: str) -> Wallet:
        """Открывает файл; кошелёк возвращается РАЗБЛОКИРОВАННЫМ (без срока) — вызовите ``lock()`` или ``unlock(…, timeout)``."""
        secure_file_permissions(Path(path))
        doc, key, inner = _read_file(Path(path), password)
        w = cls(path, inner["mnemonic"], key, bytes.fromhex(doc["salt"]), doc["n"], inner["count"])
        if w._kdf_n < KDF_N:           # слабый файл прошлой версии: усиливаем
            w._salt = os.urandom(16)
            w._file_key, w._kdf_n = _kdf(password, w._salt, KDF_N), KDF_N
            w.save()
        return w

    def save(self) -> None:
        self._require_unlocked()
        nonce = os.urandom(12)
        inner = json.dumps({"mnemonic": self._mnemonic, "count": len(self._addresses)}).encode()
        data = ChaCha20Poly1305(self._file_key).encrypt(nonce, inner, b"arcoin-wallet")
        doc = {"version": FORMAT_VERSION, "n": self._kdf_n, "salt": self._salt.hex(), "nonce": nonce.hex(), "data": data.hex()}
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(doc))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)  # атомарно: либо старый файл, либо новый
        _fsync_dir(self.path.parent)

    def export_mnemonic(self) -> str:
        self._require_unlocked()
        return self._mnemonic

    # ---------------------------------------------------------------- адреса

    @property
    def addresses(self) -> list[str]:
        return list(self._addresses)

    def scan_chain(self, chain, gap: int = SCAN_GAP) -> int:
        """Ищет в цепи монеты на адресах дальше уже выданных (gap-сканирование, как в биткоине).

        Выдаёт адреса, пока не встретится ``gap`` подряд пустых после последнего адреса с монетами. Возвращает, сколько
        адресов добавлено. Нужен разблокированный кошелёк. Видит только то, что лежит в UTXO сейчас: адрес, с которого
        всё потрачено без сдачи на него, «пустой» — поэтому ``gap`` не стоит делать маленьким.
        """
        self._require_unlocked()
        if gap < 1:
            raise ValueError("gap >= 1")
        before = len(self._addresses)
        last_used = max((i for i, a in enumerate(self._addresses) if chain.balance(a) > 0), default=-1)
        while len(self._addresses) - 1 - last_used < gap and len(self._addresses) < MAX_SCAN_ADDRESSES:
            addr = self._derive_next()
            if chain.balance(addr) > 0:
                last_used = len(self._addresses) - 1
        added = len(self._addresses) - before
        if added:
            self.save()
        return added

    def new_address(self) -> str:
        self._require_unlocked()
        addr = self._derive_next()
        self.save()
        return addr

    def owns(self, address: str) -> bool:
        return address in self._addresses

    # ------------------------------------------------------------------ суммы

    def balance(self, chain) -> int:
        """Всё, что лежит в цепи на адресах кошелька (зрелое и незрелое). Подробности — ``balances``."""
        return sum(chain.balance(a) for a in self._addresses)

    def balances(self, chain, mempool=None) -> dict:
        """Баланс по статусам (все суммы в ARCm).

        * ``confirmed`` — подтверждено и зрело: обычные выходы и награды (coinbase), которым уже ``COINBASE_MATURITY`` блоков;
        * ``immature`` — награды младше ``COINBASE_MATURITY`` блоков: они в цепи, но тратить их пока нельзя;
        * ``spendable`` — часть ``confirmed``, не занятая неподтверждёнными транзакциями (то, что можно отправить прямо сейчас);
        * ``pending_in`` — входящие выходы транзакций из mempool (включая сдачу), ещё не в блоке;
        * ``pending_out`` — выходы из ``confirmed``, уже потраченные транзакциями из mempool;
        * ``total`` — ожидаемый итог после включения всего в блоки: ``confirmed − pending_out + immature + pending_in``.
        ``immature_outputs`` — по каждой незрелой награде: сумма, высота блока и сколько блоков осталось.
        """
        height = chain.height + 1
        confirmed = immature = pending_out = 0
        immature_outputs = []
        for addr in self._addresses:
            for point, out in chain.utxo.utxos_for(addr):
                if not chain.is_mature(point, height):
                    created = chain._coinbase_height[point]
                    immature += out.amount
                    immature_outputs.append({
                        "amount": out.amount, "address": addr, "height": created,
                        "confirmations": height - created,
                        "blocks_left": params.COINBASE_MATURITY - (height - created)})
                    continue
                confirmed += out.amount
                if mempool is not None and mempool.spender_of(point) is not None:
                    pending_out += out.amount
        pending_in = 0
        if mempool is not None:
            mine = set(self._addresses)
            for entry in mempool.entries():
                for point, out in entry.tx.outpoints():
                    if out.address in mine and mempool.spender_of(point) is None:
                        pending_in += out.amount
        immature_outputs.sort(key=lambda o: (o["blocks_left"], o["height"]))
        return {"confirmed": confirmed, "spendable": confirmed - pending_out, "immature": immature,
                "pending_in": pending_in, "pending_out": pending_out,
                "total": confirmed - pending_out + immature + pending_in,
                "maturity": params.COINBASE_MATURITY, "immature_outputs": immature_outputs}

    def spendable(self, chain, mempool=None) -> list[tuple[OutPoint, TxOutput]]:
        """Выходы, которые можно потратить в следующем блоке: зрелые и не занятые транзакциями пула."""
        height = chain.height + 1
        result = []
        for addr in self._addresses:
            for point, out in chain.utxo.utxos_for(addr):
                if not chain.is_mature(point, height):
                    continue
                if mempool is not None and mempool.spender_of(point) is not None:
                    continue
                result.append((point, out))
        return result

    # ------------------------------------------------------------ транзакции

    def create_transfer(self, chain, to_address: str, amount: int, *, fee: int | None = None,
                        mempool=None, fee_rate: int = 1, allow_high_fee: bool = False) -> Transaction:
        """Подписанная транзакция. ``fee=None`` — комиссия ``fee_rate`` ARCm за байт (по умолчанию как min_fee_rate пула).

        Защита от опечаток: комиссия больше суммы перевода отклоняется, пока не передан ``allow_high_fee=True``.
        """
        self._require_unlocked()
        if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
            raise ValueError("Сумма должна быть целым числом ARCm > 0")
        if fee is not None and (isinstance(fee, bool) or not isinstance(fee, int)):
            raise ValueError("Комиссия должна быть целым числом ARCm")
        cu.address_to_hash160(to_address)  # ValueError на некорректном адресе
        coins = sorted(self.spendable(chain, mempool), key=lambda it: (-it[1].amount, it[0].txid, it[0].index))
        if fee is not None:
            used, tx = fee, self._build(coins, to_address, amount, fee)
        else:
            used, tx = 0, self._build(coins, to_address, amount, 0)
            for _ in range(3):  # размер зависит от числа входов, а оно — от комиссии: сходится за 1–2 прохода
                used = fee_rate * len(tx.to_bytes())
                tx = self._build(coins, to_address, amount, used)
                if len(tx.to_bytes()) * fee_rate <= used:
                    break
            else:
                used = fee_rate * len(tx.to_bytes())
                tx = self._build(coins, to_address, amount, used)
        if used > amount and not allow_high_fee:
            raise ValueError(f"Комиссия {used} ARCm больше суммы перевода {amount} ARCm — похоже на ошибку; "
                             f"если так и задумано, разрешите явно (allow_high_fee)")
        return tx

    def _build(self, coins, to_address: str, amount: int, fee: int) -> Transaction:
        if fee < 0:
            raise ValueError("Комиссия не может быть отрицательной")
        target, selected, total = amount + fee, [], 0
        for item in coins:
            selected.append(item)
            total += item[1].amount
            if total >= target:
                break
        else:
            raise InsufficientFunds(f"Нужно {target} ARCm, доступно {total} ARCm зрелых и не занятых в mempool выходов")
        outputs = [TxOutput(amount, to_address)]
        if change := total - target:
            outputs.append(TxOutput(change, selected[0][1].address))
        tx = Transaction([TxInput(p) for p, _ in selected], outputs)
        for i, (_, out) in enumerate(selected):
            tx.sign(self._keys[out.address], i)
        return tx


def _read_file(path: Path, password: str) -> tuple[dict, bytes, dict]:
    """Читает и расшифровывает файл: (документ, ключ файла, внутренности). Только WalletError."""
    try:
        doc = json.loads(Path(path).read_text())
        if doc["version"] != FORMAT_VERSION:
            raise WalletError(f"Неизвестная версия кошелька: {doc['version']} (нужна {FORMAT_VERSION})")
        n = _check_kdf_n(doc["n"])
        salt, nonce, data = bytes.fromhex(doc["salt"]), bytes.fromhex(doc["nonce"]), bytes.fromhex(doc["data"])
        key = _kdf(check_password(password), salt, n)
        inner = json.loads(ChaCha20Poly1305(key).decrypt(nonce, data, b"arcoin-wallet"))
        phrase, count = inner["mnemonic"], int(inner["count"])
    except InvalidTag as e:
        raise WrongPassword("Неверный пароль") from e
    except OSError as e:
        raise WalletError(f"Не удалось прочитать файл кошелька: {e}") from e
    except (KeyError, ValueError, TypeError) as e:
        raise WalletError(f"Файл кошелька повреждён: {e}") from e
    if not isinstance(phrase, str) or not _WORDS.check(phrase) or not 1 <= count <= 100_000:
        raise WalletError("Файл кошелька повреждён: фраза или число адресов")
    return doc, key, {"mnemonic": phrase, "count": count}


# ------------------------------------------------------------------------------------------ CLI

def check_phrase(phrase: str) -> str:
    """Приводит фразу к каноничному виду и проверяет. Ошибка объясняет, ЧТО не так (номер слова), а не просто «неверно»."""
    words = phrase.replace(",", " ").split()
    words = [w.lower() for w in words]
    if len(words) != 24:
        raise WalletError(f"Нужно 24 слова, введено {len(words)}")
    wordlist = set(_WORDS.wordlist)
    bad = [f"{i + 1}-е «{w}»" for i, w in enumerate(words) if w not in wordlist]
    if bad:
        raise WalletError("Слова нет в списке BIP39 (опечатка?): " + ", ".join(bad[:5]))
    canon = " ".join(words)
    if not _WORDS.check(canon):
        raise WalletError("Все слова верные, но контрольная сумма не сходится: перепутан порядок или одно слово другое")
    return canon


def ask_phrase(prompt: str = "Введите 24 слова через пробел (ввод скрыт): ") -> str:
    """Сид-фраза из ARCOIN_WALLET_PHRASE или с терминала (без эха). Проверяется ``check_phrase``."""
    if env := os.environ.pop("ARCOIN_WALLET_PHRASE", None):
        return check_phrase(env)
    if not sys.stdin.isatty():
        return check_phrase(sys.stdin.readline())
    return check_phrase(getpass.getpass(prompt))


def ask_phrase_retry(attempts: int = 3) -> str:
    """Интерактивный ввод фразы с повторами при опечатке."""
    for left in range(attempts, 0, -1):
        try:
            return ask_phrase()
        except WalletError as e:
            print(f"  ошибка: {e}")
            if left == 1 or not sys.stdin.isatty():
                raise
            print("  попробуйте ещё раз")
    raise WalletError("фраза не принята")     # недостижимо


def ask_password(confirm: bool = False, prompt: str = "Пароль кошелька: ") -> str:
    """Пароль из ARCOIN_WALLET_PASSWORD или с терминала (без эха).

    Переменная после чтения удаляется из окружения процесса: дочерние процессы её не унаследуют.
    (В /proc/<pid>/environ исходное значение остаётся видно владельцу процесса и root — для постоянной работы
    предпочтительнее вводить пароль с терминала.)
    """
    if env := os.environ.pop("ARCOIN_WALLET_PASSWORD", None):
        return check_password(env)
    if not sys.stdin.isatty():
        raise WalletError("Нет терминала: задайте пароль в ARCOIN_WALLET_PASSWORD")
    pw = check_password(getpass.getpass(prompt))
    if confirm and getpass.getpass("Повторите пароль: ") != pw:
        raise WalletError("Пароли не совпали")
    return pw


def _scan_offline(w: Wallet, datadir: Path, gap: int, force: bool = False) -> None:
    """После восстановления: если рядом лежит скачанная цепь (и нода не запущена) — досканировать адреса по ней."""
    db = datadir / "chain.db"
    if not db.exists():
        if force:
            print("Цепи нет (chain.db): запустите ноду, дождитесь синхронизации и выполните `rescan` в консоли.")
        else:
            print("Цепь ещё не скачана: нода сама досканирует адреса после синхронизации.")
        return
    try:
        from blockchain import Blockchain
        chain = Blockchain(storage=db)
    except Exception as e:      # noqa: BLE001 — например, база занята запущенной нодой
        print(f"Не удалось открыть цепь ({e}); досканирование будет сделано нодой после синхронизации.")
        return
    try:
        added = w.scan_chain(chain, gap)
        print(f"Найдено дополнительных адресов с монетами: {added}; всего адресов {len(w.addresses)}")
    finally:
        chain.close()


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Arcoin: управление файлом кошелька (офлайн)")
    ap.add_argument("action", choices=["create", "restore", "addresses", "showseed", "rescan"])
    ap.add_argument("--datadir", default="arcoin-data")
    ap.add_argument("--count", type=int, default=RESTORE_COUNT, help="restore: сколько адресов выдать")
    ap.add_argument("--gap", type=int, default=SCAN_GAP, help="restore/rescan: сколько пустых адресов подряд считать концом списка")
    ns = ap.parse_args(argv)
    path = Path(ns.datadir) / "wallet.json"
    try:
        if ns.action == "create":
            path.parent.mkdir(parents=True, exist_ok=True)
            w, phrase = Wallet.create(path, ask_password(confirm=True))
            print("ЗАПИШИТЕ фразу на бумагу и храните офлайн. Она показывается один раз:\n\n  " + phrase + "\n")
            print("Первый адрес:", w.addresses[0])
        elif ns.action == "restore":
            path.parent.mkdir(parents=True, exist_ok=True)
            phrase = ask_phrase_retry()
            w = Wallet.restore(path, phrase, ask_password(confirm=True), ns.count)
            print(f"Восстановлено адресов: {len(w.addresses)}; первый: {w.addresses[0]}")
            _scan_offline(w, Path(ns.datadir), ns.gap)
        elif ns.action == "rescan":
            w = Wallet.load(path, ask_password())
            _scan_offline(w, Path(ns.datadir), ns.gap, force=True)
        else:
            w = Wallet.load(path, ask_password())
            print(w.export_mnemonic() if ns.action == "showseed" else "\n".join(w.addresses))
    except (WalletError, OSError, ValueError) as e:
        print(f"ошибка: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
