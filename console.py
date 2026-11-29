"""Интерактивная консоль кошелька: ``python console.py [--datadir D] [--rpc host:port]``.

Работает поверх JSON-RPC запущенной ноды (``python node.py``), токен берётся из ``rpc.cookie``.
Команды: ``help``, ``balance`` (``watch``), ``address``, ``new``, ``send``, ``unlock``, ``lock``, ``status``,
``mine``, ``info``, ``peers``, ``seed``, ``quit``.

Безопасность:
* кошелёк на ноде по умолчанию заблокирован; ``send``/``new`` разблокируют его на короткое время и сразу блокируют снова;
* пароль вводится без эха и нигде не сохраняется; он уходит на ноду по loopback (RPC на внешнем адресе разблокировку не принимает);
* перед отправкой показываются получатель, сумма и комиссия; подтверждение — ввод последних 4 символов адреса получателя
  (защита от подмены адреса в буфере обмена и от случайного Enter);
* ``seed`` читает файл кошелька напрямую (нужен пароль) и ничего не пишет на диск.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import time
from pathlib import Path

import cli
import params
from amount import TICKER

try:                       # история команд и стрелки — если доступен readline (команды, не пароли: getpass его обходит)
    import readline  # noqa: F401
except ImportError:        # pragma: no cover
    pass

UNLOCK_FOR_OPERATION = 120   # секунд: окно разблокировки на одну операцию

_COLORS = {"head": "1", "ok": "1;32", "warn": "33", "dim": "2", "err": "31"}


class ConsoleError(Exception):
    """Понятная пользователю ошибка (RPC, ввод)."""


class Console:
    def __init__(self, url: str, token: str, datadir: Path, *, input_fn=input, password_fn=getpass.getpass,
                 out=sys.stdout, color: bool | None = None) -> None:
        self.url, self.token, self.datadir = url, token, datadir
        self.input, self.password, self.out = input_fn, password_fn, out
        self.color = out.isatty() and "NO_COLOR" not in os.environ if color is None else color
        self.commands = {
            "help": self.do_help, "?": self.do_help, "balance": self.do_balance, "b": self.do_balance,
            "watch": self.do_watch, "address": self.do_address, "addresses": self.do_addresses, "new": self.do_new,
            "send": self.do_send, "s": self.do_send, "unlock": self.do_unlock, "lock": self.do_lock,
            "status": self.do_status, "mine": self.do_mine, "info": self.do_info, "peers": self.do_peers,
            "seed": self.do_seed, "rescan": self.do_rescan, "tor": self.do_tor,
        }

    # ----------------------------------------------------------------- вывод / RPC

    def style(self, text: str, kind: str = "") -> str:
        code = _COLORS.get(kind)
        return f"\033[{code}m{text}\033[0m" if self.color and code else text

    def say(self, text: str = "") -> None:
        print(text, file=self.out)

    def rpc(self, method: str, *args):
        try:
            reply = cli.call(self.url, self.token, method, list(args))
        except OSError as e:
            raise ConsoleError(f"нода недоступна ({e}). Запущена ли `python node.py`?") from e
        if "error" in reply:
            raise ConsoleError(reply["error"]["message"])
        return reply["result"]

    def ask(self, prompt: str) -> str:
        return self.input(prompt).strip()

    # ----------------------------------------------------------------- цикл

    def run(self) -> int:
        self.say(self.style(f"Arcoin · консоль кошелька ({TICKER})", "head"))
        try:
            self.do_status([])
        except ConsoleError as e:
            self.say(self.style(f"ошибка: {e}", "err"))
            return 2
        self.say(self.style("help — список команд, quit — выход", "dim"))
        while True:
            try:
                line = self.ask("arc> ")
            except (EOFError, KeyboardInterrupt):
                self.say()
                break
            parts = line.split()
            if not parts:
                continue
            name, args = parts[0].lower(), parts[1:]
            if name in ("quit", "exit", "q"):
                break
            fn = self.commands.get(name)
            if fn is None:
                self.say(self.style(f"неизвестная команда {name!r}; help — список", "err"))
                continue
            try:
                fn(args)
            except ConsoleError as e:
                self.say(self.style(f"ошибка: {e}", "err"))
            except KeyboardInterrupt:
                self.say(self.style("отменено", "dim"))
            except EOFError:
                break
        return 0

    # ----------------------------------------------------------------- команды

    def do_help(self, args) -> None:
        self.say("""
  balance (b)          баланс: доступно, подтверждено, не подтверждено (<%d блоков), в mempool
  watch [сек]          обновлять баланс каждые N секунд (по умолчанию 10), Ctrl+C — стоп
  address              основной адрес для получения;  addresses — все адреса кошелька
  new                  выдать новый адрес (потребует пароль)
  send (s) [адрес сумма_ARC]   отправить; покажет комиссию и попросит подтверждение
  unlock [сек]         разблокировать кошелёк (по умолчанию 300 с);  lock — заблокировать сейчас
  status               состояние кошелька и ноды
  mine start|stop      майнинг на адрес кошелька
  info / peers         сведения о ноде / подключённые пиры
  rescan [N]           после восстановления по фразе: найти адреса с монетами (нужен пароль)
  tor                  состояние Tor и ваш onion-адрес
  seed                 показать сид-фразу (пароль; смотрите, чтобы за спиной никого не было)
  quit                 выход
""" % params.COINBASE_MATURITY)

    def do_balance(self, args) -> None:
        self.say(cli.format_balances(self.rpc("getbalances"), self.style))

    def do_watch(self, args) -> None:
        try:
            interval = max(2.0, float(args[0])) if args else 10.0
        except ValueError:
            raise ConsoleError("watch [секунды]")
        self.say(self.style("Ctrl+C — остановить", "dim"))
        try:
            while True:
                if self.out.isatty():
                    self.say("\033[2J\033[H" + time.strftime("%H:%M:%S"))
                self.do_balance([])
                time.sleep(interval)
        except KeyboardInterrupt:
            self.say()

    def do_address(self, args) -> None:
        self.say(self.rpc("listaddresses")[0])

    def do_addresses(self, args) -> None:
        for i, a in enumerate(self.rpc("listaddresses")):
            self.say(f"  {i:>3}  {a}")

    def do_status(self, args) -> None:
        info = self.rpc("getinfo")
        w = self.rpc("walletstatus")
        state = (self.style("заблокирован", "ok") if w["locked"] else
                 self.style("РАЗБЛОКИРОВАН" + (f" ещё {w['unlock_seconds_left']} с" if w["unlock_seconds_left"] is not None else ""), "warn"))
        self.say(f"  нода v{info['version']} · блок {info['height']} · пиров {info['peers']} · mempool {info['mempool']}"
                 f"{' · синхронизация' if info['syncing'] else ''}{' · майнинг' if info['mining'] else ''}")
        self.say(f"  кошелёк: {state} · адресов {w['addresses']}")

    def do_info(self, args) -> None:
        for k, v in self.rpc("getinfo").items():
            self.say(f"  {k:<14}{v}")

    def do_peers(self, args) -> None:
        peers = self.rpc("getpeerinfo")
        if not peers:
            self.say("  пиров нет")
        for p in peers:
            self.say("  " + "  ".join(f"{k}={v}" for k, v in p.items()))

    def do_mine(self, args) -> None:
        if args[:1] == ["start"]:
            self.say(f"майнинг на {self.rpc('startmining')}")
        elif args[:1] == ["stop"]:
            self.rpc("stopmining")
            self.say("майнинг остановлен")
        else:
            m = self.rpc("getmininginfo")
            self.say(f"  майнинг: {'идёт' if m['running'] else 'выключен'} · найдено блоков {m['blocks_found']}"
                     f"{' · адрес ' + m['address'] if m['address'] else ''}\n  mine start | mine stop")

    # ---- блокировка

    def _prompt_password(self) -> str:
        pw = self.password("Пароль кошелька: ")
        if not pw:
            raise ConsoleError("пароль не введён")
        return pw

    def do_unlock(self, args) -> None:
        try:
            seconds = int(args[0]) if args else 300
        except ValueError:
            raise ConsoleError("unlock [секунды]")
        self.rpc("walletpassphrase", self._prompt_password(), seconds)
        self.say(self.style(f"разблокирован на {seconds} с (lock — заблокировать сразу)", "warn"))

    def do_lock(self, args) -> None:
        self.rpc("walletlock")
        self.say(self.style("кошелёк заблокирован", "ok"))

    def _unlocked_for_operation(self) -> bool:
        """Разблокирует кошелёк на время операции. True — если разблокировали мы (значит, и блокировать обратно нам)."""
        if not self.rpc("walletstatus")["locked"]:
            return False
        self.rpc("walletpassphrase", self._prompt_password(), UNLOCK_FOR_OPERATION)
        return True

    def do_new(self, args) -> None:
        mine = self._unlocked_for_operation()
        try:
            self.say(f"новый адрес: {self.rpc('getnewaddress')}")
        finally:
            if mine:
                self.rpc("walletlock")

    def do_rescan(self, args) -> None:
        """Найти адреса с монетами дальше выданных (нужно после восстановления по фразе, когда нода синхронизировалась)."""
        try:
            gap = int(args[0]) if args else 20
        except ValueError:
            raise ConsoleError("rescan [сколько пустых адресов подряд считать концом, по умолчанию 20]")
        mine = self._unlocked_for_operation()
        try:
            r = self.rpc("rescanwallet", gap)
        finally:
            if mine:
                self.rpc("walletlock")
        self.say(self.style(f"добавлено адресов: {r['added']}, всего {r['addresses']}", "ok"))

    def do_tor(self, args) -> None:
        info = self.rpc("getinfo")
        if not info.get("tor"):
            self.say("  Tor не подключён (нода работает напрямую)")
        elif info.get("onion"):
            self.say(f"  Tor работает. Ваш onion-адрес: {info['onion']}:{params.DEFAULT_PORT}")
            self.say(f"  друзьям: python node.py --connect {info['onion']}:{params.DEFAULT_PORT}")
        else:
            self.say("  Tor работает только на исходящие (своего onion-адреса нет)")

    # ---- отправка

    def do_send(self, args) -> None:
        address = args[0] if args else self.ask("Адрес получателя: ")
        amount_text = args[1] if len(args) > 1 else self.ask(f"Сумма в {TICKER}: ")
        try:
            amount = cli.parse_arc(amount_text.replace(",", "."))
        except ValueError as e:
            raise ConsoleError(str(e))
        fee_text = self.ask("Комиссия в ARCm (Enter — автоматически): ") if not args[2:] else args[2]
        fee = None
        if fee_text:
            try:
                fee = int(fee_text)
            except ValueError:
                raise ConsoleError("комиссия — целое число ARCm")
        mine = self._unlocked_for_operation()
        try:
            preview = self.rpc("previewsend", address, amount, fee)
            self.say("")
            self.say(f"  Получатель  {address}")
            self.say(f"  Сумма       {self.style(cli.format_arc_short(preview['amount']), 'head')}")
            self.say(f"  Комиссия    {cli.format_arc_short(preview['fee'])}  ({preview['size']} байт, входов {preview['inputs']})")
            self.say(f"  Итого спишется {cli.format_arc_short(preview['amount'] + preview['fee'])}")
            if preview["change"]:
                self.say(self.style(f"  Сдача {cli.format_arc_short(preview['change'])} вернётся на ваш адрес", "dim"))
            tail = address[-4:]
            answer = self.ask(f"Для подтверждения введите последние 4 символа адреса получателя ({self.style(tail, 'warn')}) "
                              f"или Enter для отмены: ")
            if answer != tail:
                self.say(self.style("отменено" if not answer else "не совпало — отправка отменена", "dim"))
                return
            txid = self.rpc("sendtoaddress", address, amount, preview["fee"])
            self.say(self.style("отправлено", "ok") + f" · txid {txid}")
            self.say(self.style("транзакция в mempool; подтверждение — после включения в блок (balance покажет ожидание)", "dim"))
        finally:
            if mine:
                self.rpc("walletlock")

    # ---- сид-фраза

    def do_seed(self, args) -> None:
        import wallet as wallet_mod
        pw = self._prompt_password()
        try:
            _, _, inner = wallet_mod._read_file(self.datadir / "wallet.json", pw)
        except wallet_mod.WalletError as e:
            raise ConsoleError(str(e))
        self.say(self.style("СИД-ФРАЗА — полный доступ к монетам. Никому не показывайте:", "warn"))
        self.say("\n  " + inner["mnemonic"] + "\n")
        self.say(self.style("Нажмите Enter, чтобы очистить экран…", "dim"))
        try:
            self.ask("")
        finally:
            if self.out.isatty():
                self.say("\033[2J\033[3J\033[H")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Arcoin: интерактивная консоль кошелька")
    ap.add_argument("--datadir", default="arcoin-data")
    ap.add_argument("--rpc", default=f"127.0.0.1:{params.DEFAULT_PORT - 1}")
    ns = ap.parse_args(argv)
    try:
        token = (Path(ns.datadir) / "rpc.cookie").read_text().strip()
    except OSError as e:
        print(f"ошибка: нет токена RPC ({e}). Запустите ноду: python node.py --datadir {ns.datadir}", file=sys.stderr)
        return 2
    return Console(f"http://{ns.rpc}/", token, Path(ns.datadir)).run()


if __name__ == "__main__":
    sys.exit(main())
