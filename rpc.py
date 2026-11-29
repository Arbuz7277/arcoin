"""JSON-RPC 2.0 поверх HTTP для управления нодой, кошельком и майнером.

Безопасность (см. DECISIONS.md → «RPC»):
* слушает только 127.0.0.1 по умолчанию; наружу — только явным ``--rpc-host`` (и лучше через SSH-туннель: канал не шифруется);
* доступ по токену из файла ``rpc.cookie`` в datadir (создаётся при запуске, права 600), заголовок ``Authorization: Bearer <токен>``;
* жёсткие лимиты: заголовки 8 КБ, тело 1 МБ, таймаут чтения 10 с, пакет ≤ 20 вызовов, одно соединение — один запрос;
* суммы — целые ARCm (JSON-числа с плавающей точкой для денег не используются);
* вся работа с цепью, mempool и кошельком — через ``Node._call`` (единственный рабочий поток).

Добавлено в v0.9.0:
* заголовок ``Host`` проверяется (защита от DNS-rebinding из браузера): допустимы только ``127.0.0.1``/``localhost``/``[::1]``,
  если RPC слушает loopback; при явном ``--rpc-host`` на внешний адрес проверка отключается (и пишется предупреждение);
* после ``MAX_AUTH_FAILS`` неверных токенов с одного IP за ``AUTH_WINDOW`` секунд доступ с него закрыт (429) на ``AUTH_BAN`` секунд;
* ``rpc.cookie`` всегда создаётся с правами 600 (даже если файл уже существовал с другими) и удаляется при остановке;
* кошелёк блокируется: ``getnewaddress``/``sendtoaddress`` требуют ``walletpassphrase``; автоблокировка по таймеру.
  Пароль идёт по RPC открытым текстом, поэтому разблокировка допустима только по loopback-соединению.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import math
import os
import secrets
import time
from pathlib import Path
from typing import Any, Callable

import crypto_utils as cu
from block import Block, InvalidBlock
from mempool import MempoolError, TxRejected
from mining import MinerTask
from transactions import Transaction, TransactionError
from wallet import DEFAULT_UNLOCK_SECONDS, Wallet, WalletError

log = logging.getLogger("arcoin.rpc")

MAX_HEADER = 8 * 1024
MAX_BODY = 1_000_000
READ_TIMEOUT = 10.0
MAX_BATCH = 20
MAX_AUTH_FAILS = 5
AUTH_WINDOW = 60.0
AUTH_BAN = 300.0
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}

# Коды ошибок JSON-RPC 2.0 + свои (-1…-9).
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
APP_ERROR = -1


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


def make_cookie(path: Path) -> str:
    """Новый токен в файле с правами 600. Старый файл удаляется, а не перезаписывается: права на нём могли быть шире."""
    token = secrets.token_hex(32)
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token)
    return token


def _host_only(value: str) -> str:
    """'127.0.0.1:28332' → '127.0.0.1'; '[::1]:28332' → '[::1]'."""
    value = value.strip().lower()
    if value.startswith("["):
        return value.split("]", 1)[0] + "]"
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


class RpcServer:
    def __init__(self, node, wallet: Wallet | None, token: str, *, host: str = "127.0.0.1", port: int = 28332,
                 stop_event: asyncio.Event | None = None, clock=time.monotonic, cookie_path: Path | None = None) -> None:
        self.node, self.wallet, self.token = node, wallet, token
        self.host, self.port = host, port
        self.cookie_path = cookie_path
        self._clock = clock
        self._auth_fails: dict[str, list[float]] = {}
        self._auth_banned: dict[str, float] = {}
        self._autolock: asyncio.Task | None = None
        self.stop_event = stop_event or asyncio.Event()
        self.miner: MinerTask | None = None
        self._server: asyncio.base_events.Server | None = None
        self.methods: dict[str, Callable] = {
            name[4:]: getattr(self, name) for name in dir(self) if name.startswith("rpc_")
        }

    @property
    def _loopback_only(self) -> bool:
        return self.host in ("127.0.0.1", "localhost", "::1")

    async def start(self) -> None:
        if not self._loopback_only:
            log.warning("RPC слушает %s: канал без шифрования, токен и пароль идут открытым текстом — "
                        "используйте SSH-туннель", self.host)
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        if self.wallet is not None:
            self._autolock = asyncio.create_task(self._autolock_loop())

    async def stop(self) -> None:
        if self._autolock:
            self._autolock.cancel()
        if self.wallet is not None:
            await self.node._call(self.wallet.lock)
        if self.miner:
            await self.miner.stop()
        if self._server:
            self._server.close()
        if self.cookie_path is not None:
            try:
                self.cookie_path.unlink()
            except OSError:
                pass

    async def _autolock_loop(self) -> None:
        """Раз в секунду гасит кошелёк с истёкшим сроком (в рабочем потоке, чтобы не мешать подписи)."""
        while True:
            await asyncio.sleep(1.0)
            if self.wallet.unlock_seconds_left == 0.0:
                await self.node._call(self.wallet.tick)

    # ------------------------------------------------------- защита от перебора токена

    def _is_banned(self, ip: str) -> bool:
        until = self._auth_banned.get(ip)
        if until is None:
            return False
        if self._clock() >= until:
            del self._auth_banned[ip]
            return False
        return True

    def _note_auth_failure(self, ip: str) -> None:
        now = self._clock()
        fails = [t for t in self._auth_fails.get(ip, []) if now - t < AUTH_WINDOW] + [now]
        self._auth_fails[ip] = fails
        if len(fails) >= MAX_AUTH_FAILS:
            self._auth_banned[ip] = now + AUTH_BAN
            del self._auth_fails[ip]
            log.warning("RPC: слишком много неверных токенов с %s — блокировка на %d с", ip, AUTH_BAN)
        if len(self._auth_fails) > 1000:     # не даём таблице расти без предела
            self._auth_fails.clear()

    # ------------------------------------------------------------------ HTTP

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            peer = writer.get_extra_info("peername")
            ip = peer[0] if peer else "?"
            status, body = await asyncio.wait_for(self._serve(reader, ip), READ_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            writer.close()
            return
        data = body.encode()
        writer.write(f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n"
                     f"Connection: close\r\n\r\n".encode() + data)
        try:
            await writer.drain()
        except ConnectionError:
            pass
        writer.close()

    async def _serve(self, reader: asyncio.StreamReader, ip: str = "?") -> tuple[str, str]:
        raw = await reader.readuntil(b"\r\n\r\n")
        if self._is_banned(ip):
            # Заголовки и немного тела вычитываем, чтобы клиент получил 429, а не сброс соединения; большее — не читаем.
            try:
                length = int(next((ln.split(":", 1)[1] for ln in raw.decode("latin-1").split("\r\n")
                                   if ln.lower().startswith("content-length:")), "0"))
            except ValueError:
                length = 0
            await reader.read(min(max(length, 0), 4096))
            return "429 Too Many Requests", "{}"
        if len(raw) > MAX_HEADER:
            return "431 Request Header Fields Too Large", "{}"
        lines = raw.decode("latin-1").split("\r\n")
        if not lines[0].startswith("POST "):
            return "405 Method Not Allowed", "{}"
        headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:] if ":" in ln)}
        if self._loopback_only and _host_only(headers.get("host", "")) not in LOOPBACK_HOSTS:
            return "403 Forbidden", "{}"
        supplied = headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(supplied.encode(), self.token.encode()):
            self._note_auth_failure(ip)
            return "401 Unauthorized", "{}"
        try:
            length = int(headers.get("content-length", ""))
        except ValueError:
            return "411 Length Required", "{}"
        if not 0 <= length <= MAX_BODY:
            return "413 Payload Too Large", "{}"
        body = await reader.readexactly(length)
        return "200 OK", json.dumps(await self.dispatch(body))

    # --------------------------------------------------------------- JSON-RPC

    async def dispatch(self, body: bytes) -> Any:
        try:
            req = json.loads(body)
        except ValueError:
            return self._error(None, PARSE_ERROR, "Некорректный JSON")
        if isinstance(req, list):
            if not req or len(req) > MAX_BATCH:
                return self._error(None, INVALID_REQUEST, f"Пакет должен содержать 1…{MAX_BATCH} вызовов")
            return [await self._one(r) for r in req]
        return await self._one(req)

    async def _one(self, req: Any) -> dict:
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return self._error(None, INVALID_REQUEST, "Некорректный запрос")
        rid, params = req.get("id"), req.get("params", [])
        fn = self.methods.get(req["method"])
        if fn is None:
            return self._error(rid, METHOD_NOT_FOUND, f"Нет метода {req['method']}")
        if not isinstance(params, (list, dict)):
            return self._error(rid, INVALID_PARAMS, "params — массив или объект")
        try:
            result = await (fn(*params) if isinstance(params, list) else fn(**params))
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        except RpcError as e:
            return self._error(rid, e.code, e.message)
        except TypeError as e:
            return self._error(rid, INVALID_PARAMS, f"Неверные параметры: {e}")
        except (ValueError, WalletError, TransactionError, TxRejected, MempoolError, InvalidBlock) as e:
            code = getattr(e, "code", None)
            return self._error(rid, APP_ERROR, f"{code}: {e}" if isinstance(code, str) else str(e))
        except Exception:   # noqa: BLE001 — детали не отдаём клиенту, только в лог
            log.exception("сбой метода %s", req["method"])
            return self._error(rid, INTERNAL, "Внутренняя ошибка")

    @staticmethod
    def _error(rid: Any, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}

    # ---------------------------------------------------------------- помощники

    def _need_wallet(self) -> Wallet:
        if self.wallet is None:
            raise RpcError(APP_ERROR, "Нода запущена без кошелька (--no-wallet)")
        return self.wallet

    @staticmethod
    def _hash(text: str) -> bytes:
        try:
            h = bytes.fromhex(text)
        except (ValueError, TypeError) as e:
            raise ValueError("Ожидался хеш в hex") from e
        if len(h) != 32:
            raise ValueError("Хеш — 32 байта (64 hex-символа)")
        return h

    @staticmethod
    def _int(value: Any, name: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{name}: нужно целое число")
        return value

    # ------------------------------------------------------------------ методы

    async def rpc_getinfo(self) -> dict:
        n = self.node
        def work():
            return {"height": n.chain.height, "bestblockhash": n.chain.tip_hash.hex(), "mempool": len(n.mempool),
                    "bits": n.chain.tip.header.bits}
        info = await n._call(work)
        from version import __version__
        info.update(version=__version__, peers=len(n.ready_peers), syncing=n.syncing,
                    onion=n.config.onion_address, tor=bool(n.config.socks_proxy),
                    mining=bool(self.miner and self.miner.running))
        return info

    async def rpc_getblockcount(self) -> int:
        return await self.node._call(lambda: self.node.chain.height)

    async def rpc_getbestblockhash(self) -> str:
        return await self.node._call(lambda: self.node.chain.tip_hash.hex())

    async def rpc_getblockhash(self, height: int) -> str:
        height = self._int(height, "height")
        def work():
            block = self.node.chain.get_block_by_height(height)
            if block is None:
                raise RpcError(APP_ERROR, "Нет блока такой высоты")
            return block.hash_hex
        return await self.node._call(work)

    async def rpc_getblock(self, blockhash: str) -> dict:
        h = self._hash(blockhash)
        def work():
            block = self.node.chain.get_block(h)
            if block is None:
                raise RpcError(APP_ERROR, "Блок не найден")
            return block.to_dict()
        return await self.node._call(work)

    async def rpc_getmempoolinfo(self) -> dict:
        m = self.node.mempool
        return await self.node._call(lambda: {"size": len(m), "bytes": m.total_bytes, "total_fees": m.total_fees})

    async def rpc_getrawmempool(self) -> list[str]:
        return await self.node._call(lambda: [e.txid.hex() for e in self.node.mempool.entries()])

    async def rpc_getpeerinfo(self) -> list[dict]:
        return [p.info() for p in self.node.ready_peers]

    async def rpc_addnode(self, address: str) -> bool:
        from node import _parse_peer
        host, port, ident = _parse_peer(address)
        await self.node.connect(host, port, ident, wait_ready=False)
        return True

    async def rpc_sendrawtransaction(self, hex_tx: str) -> str:
        try:
            tx = Transaction.from_bytes(bytes.fromhex(hex_tx))
        except Exception as e:   # noqa: BLE001
            raise ValueError(f"Транзакция не разобрана: {e}") from e
        return (await self.node.submit_tx(tx)).txid.hex()

    # ---- кошелёк

    async def rpc_getaddressbalance(self, address: str) -> int:
        cu.address_to_hash160(address)
        return await self.node._call(lambda: self.node.chain.balance(address))

    async def rpc_getbalance(self) -> int:
        """Всё, что лежит в цепи на адресах кошелька (зрелое + незрелое), ARCm."""
        w = self._need_wallet()
        return await self.node._call(lambda: w.balance(self.node.chain))

    async def rpc_getbalances(self) -> dict:
        """Баланс по статусам: confirmed / spendable / immature / pending_in / pending_out / total (ARCm), см. ``Wallet.balances``."""
        w = self._need_wallet()
        def work():
            data = w.balances(self.node.chain, self.node.mempool)
            data["height"] = self.node.chain.height
            return data
        return await self.node._call(work)

    async def rpc_walletstatus(self) -> dict:
        w = self._need_wallet()
        def work():
            left = w.unlock_seconds_left
            return {"locked": w.is_locked, "unlock_seconds_left": None if left is None else math.ceil(left),
                    "addresses": len(w.addresses)}
        return await self.node._call(work)

    async def rpc_walletpassphrase(self, password: str, timeout: int = DEFAULT_UNLOCK_SECONDS) -> bool:
        w = self._need_wallet()
        if not self._loopback_only:
            raise RpcError(APP_ERROR, "Разблокировка по RPC разрешена только при RPC на loopback (пароль не шифруется)")
        if not isinstance(password, str):
            raise ValueError("password: нужна строка")
        timeout = self._int(timeout, "timeout")
        # scrypt с большим N тяжёл — выполняется в рабочем потоке, как и всё про кошелёк
        await self.node._call(lambda: w.unlock(password, timeout))
        return True

    async def rpc_walletlock(self) -> bool:
        w = self._need_wallet()
        await self.node._call(w.lock)
        return True

    async def rpc_previewsend(self, address: str, amount: int, fee: int | None = None, allow_high_fee: bool = False) -> dict:
        """Собирает и подписывает перевод, НЕ отправляя: показывает комиссию, размер и сдачу (нужен разблокированный кошелёк)."""
        w = self._need_wallet()
        amount = self._int(amount, "amount")
        if fee is not None:
            fee = self._int(fee, "fee")
        def work():
            tx = w.create_transfer(self.node.chain, address, amount, fee=fee, mempool=self.node.mempool,
                                   allow_high_fee=bool(allow_high_fee))
            spent = sum(self.node.chain.utxo.get(i.outpoint).amount for i in tx.inputs)
            fee_paid = spent - tx.total_output
            return {"to": address, "amount": amount, "fee": fee_paid, "size": len(tx.to_bytes()),
                    "inputs": len(tx.inputs), "change": spent - amount - fee_paid}
        return await self.node._call(work)

    async def rpc_listaddresses(self) -> list[str]:
        return self._need_wallet().addresses

    async def rpc_getnewaddress(self) -> str:
        w = self._need_wallet()
        return await self.node._call(w.new_address)

    async def rpc_rescanwallet(self, gap: int = 20) -> dict:
        """Gap-сканирование: найти адреса с монетами дальше выданных (после восстановления по фразе). Нужен unlock."""
        w = self._need_wallet()
        gap = self._int(gap, "gap")
        if not 1 <= gap <= 1000:
            raise RpcError(INVALID_PARAMS, "gap: от 1 до 1000")
        added = await self.node._call(lambda: w.scan_chain(self.node.chain, gap))
        return {"added": added, "addresses": len(w.addresses)}

    async def rpc_listunspent(self) -> list[dict]:
        w = self._need_wallet()
        def work():
            return [{"txid": p.txid.hex(), "vout": p.index, "address": o.address, "amount": o.amount}
                    for p, o in w.spendable(self.node.chain, self.node.mempool)]
        return await self.node._call(work)

    async def rpc_sendtoaddress(self, address: str, amount: int, fee: int | None = None, allow_high_fee: bool = False) -> str:
        w = self._need_wallet()
        amount = self._int(amount, "amount")
        if fee is not None:
            fee = self._int(fee, "fee")
        def work():
            return w.create_transfer(self.node.chain, address, amount, fee=fee, mempool=self.node.mempool,
                                     allow_high_fee=bool(allow_high_fee))
        tx = await self.node._call(work)
        return (await self.node.submit_tx(tx)).txid.hex()

    # ---- майнер и управление

    async def rpc_startmining(self, address: str | None = None) -> str:
        if address is None:
            address = self._need_wallet().addresses[0]
        cu.address_to_hash160(address)
        if self.miner and self.miner.running:
            raise RpcError(APP_ERROR, "Майнинг уже запущен")
        self.miner = MinerTask(self.node, address)
        self.miner.start()
        return address

    async def rpc_stopmining(self) -> bool:
        if self.miner:
            await self.miner.stop()
        return True

    async def rpc_getmininginfo(self) -> dict:
        m = self.miner
        return {"running": bool(m and m.running), "address": m.address if m else None,
                "blocks_found": m.blocks_found if m else 0}

    async def rpc_stop(self) -> str:
        self.stop_event.set()
        return "Остановка ноды"
