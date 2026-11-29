"""Клиент JSON-RPC: ``python cli.py [--datadir D] [--rpc host:port] метод [параметры…]``.

Суммы для ``sendtoaddress`` и ``getbalance`` задаются в ARC (десятичная дробь, до 9 знаков) и пересчитываются в ARCm.
Остальные параметры — JSON (``42``, ``true``, ``"abc"``); строка без кавычек считается строкой.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from decimal import Decimal, InvalidOperation
from pathlib import Path

import params
from amount import COIN, TICKER


def parse_arc(text: str) -> int:
    """'1.5' → 1_500_000_000 ARCm. Без float, не больше 9 знаков после запятой."""
    try:
        d = Decimal(text)
    except InvalidOperation as e:
        raise ValueError(f"Не число: {text!r}") from e
    units = d * COIN
    if units != units.to_integral_value() or units <= 0:
        raise ValueError("Сумма > 0 и не больше 9 знаков после запятой")
    return int(units)


def format_arc(units: int) -> str:
    whole, frac = divmod(units, COIN)
    return f"{whole}.{frac:09d} {TICKER}"


def format_arc_short(units: int) -> str:
    """Без хвостовых нулей: 8589934592 ARCm → '8.589934592 ARC', 0 → '0 ARC'."""
    whole, frac = divmod(abs(units), COIN)
    text = f"{whole:,}".replace(",", " ")
    if frac:
        text += "." + f"{frac:09d}".rstrip("0")
    return f"{'-' if units < 0 else ''}{text} {TICKER}"


def format_eta(blocks: int) -> str:
    seconds = max(0, blocks) * params.TARGET_BLOCK_TIME
    h, m = divmod(seconds // 60, 60)
    return f"~{h} ч {m:02d} мин" if h else f"~{m} мин"


def format_balances(b: dict, style=lambda text, kind="": text, max_rows: int = 5) -> str:
    """Читаемая сводка ``getbalances``: подтверждённые (зрелые) и неподтверждённые (младше COINBASE_MATURITY блоков)."""
    rows = [
        ("Доступно сейчас", b["spendable"], "ok", "зрелые, не заняты в mempool — можно отправить"),
        ("Подтверждено", b["confirmed"], "", f"зрелые: ≥ {b['maturity']} блоков у наград"),
        ("Не подтверждено", b["immature"], "warn", f"награды младше {b['maturity']} блоков — пока не тратятся"),
        ("Входящие в mempool", b["pending_in"], "warn", "ждут включения в блок (включая сдачу)"),
        ("Исходящие в mempool", b["pending_out"], "warn", "уже потрачено, ждёт включения в блок"),
    ]
    out = [style(f"Баланс кошелька · блок {b['height']}" if "height" in b else "Баланс кошелька", "head")]
    width = max(len(format_arc_short(v)) for _, v, *_ in rows + [("", b["total"], "", "")])
    for name, value, kind, note in rows:
        out.append(f"  {name:<21}{style(format_arc_short(value).rjust(width), kind if value else 'dim')}  {style(note, 'dim')}")
    out.append("  " + "─" * (21 + width))
    out.append(f"  {'Итого ожидается':<21}{style(format_arc_short(b['total']).rjust(width), 'head')}")
    rows_imm = b.get("immature_outputs", [])
    if rows_imm:
        out.append("")
        out.append(style("Награды, ожидающие созревания:", "dim"))
        for o in rows_imm[:max_rows]:
            out.append(f"  • {format_arc_short(o['amount'])} — блок {o['height']}, "
                       f"{o['confirmations']}/{b['maturity']} подтверждений, осталось {o['blocks_left']} "
                       f"({format_eta(o['blocks_left'])})")
        if len(rows_imm) > max_rows:
            out.append(f"  … и ещё {len(rows_imm) - max_rows}")
    return "\n".join(out)


def parse_arg(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return text


def call(url: str, token: str, method: str, params_: list):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params_}).encode()
    req = urllib.request.Request(url, body, {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Arcoin: клиент JSON-RPC")
    ap.add_argument("--datadir", default="arcoin-data")
    ap.add_argument("--rpc", default=f"127.0.0.1:{params.DEFAULT_PORT - 1}")
    ap.add_argument("method")
    ap.add_argument("args", nargs="*")
    ns = ap.parse_args(argv)
    try:
        token = (Path(ns.datadir) / "rpc.cookie").read_text().strip()
        args = [parse_arg(a) for a in ns.args]
        if ns.method == "sendtoaddress" and len(args) >= 2:
            args[1] = parse_arc(str(args[1]))
        reply = call(f"http://{ns.rpc}/", token, ns.method, args)
    except (OSError, ValueError) as e:   # URLError — подкласс OSError
        print(f"ошибка: {e}", file=sys.stderr)
        return 2
    if "error" in reply:
        print(f"ошибка {reply['error']['code']}: {reply['error']['message']}", file=sys.stderr)
        return 1
    result = reply["result"]
    if ns.method in ("getbalance", "getaddressbalance") and isinstance(result, int):
        print(format_arc(result))
    elif ns.method == "getbalances" and isinstance(result, dict):
        print(format_balances(result))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
