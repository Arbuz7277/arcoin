# Arcoin

[![tests](https://github.com/Arbuz7277/arcoin/actions/workflows/tests.yml/badge.svg)](https://github.com/Arbuz7277/arcoin/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![version](https://img.shields.io/badge/version-0.10.0-orange.svg)

**Учебная криптовалюта на Python** по образцу биткоина: UTXO, подписи Ed25519, Proof-of-Work (scrypt), шифрованный P2P, кошелёк с сид-фразой и onion-ноды через Tor.

> ⚠️ **Проект учебный.** Сеть не запущена публично, консенсус ещё может меняться, код не проходил независимый аудит. Не храните в нём реальные ценности.

## Возможности

- **Консенсус:** UTXO-модель, Ed25519, PoW на scrypt, пересчёт сложности каждые 180 блоков, халвинг каждые 1 314 000 блоков, защита от time warp
- **Сеть:** P2P с шифрованным транспортом, баны и лимиты, защита от DoS, поддержка **Tor** (onion v3, работает за NAT)
- **Кошелёк:** HD-адреса из 24-словной сид-фразы (BIP39), шифрование файла паролем, блокировка, баланс по статусам, восстановление со сканированием цепи
- **Управление:** JSON-RPC 2.0, CLI-клиент, интерактивная консоль, майнер как задача ноды
- **Хранилище:** SQLite (блоки, undo-данные, UTXO, индекс адресов), реорганизации цепи
- **Тесты:** unittest, включая сетевые сценарии из нескольких нод

## Экономика

| Параметр | Значение |
|---|---|
| Тикер | ARC (минимальная единица ARCm, 1 ARC = 10⁹ ARCm) |
| Награда за блок | 2³³ ARCm ≈ 8.589934592 ARC |
| Максимальная эмиссия | ≈ 22.574 млн ARC |
| Время блока | 120 с |
| Халвинг | каждые 1 314 000 блоков (≈ 5 лет) |
| Зрелость coinbase | 100 блоков |
| Порт P2P / RPC | 28333 / 28332 |

Все параметры — в [`params.py`](params.py), обоснования решений — в [`DECISIONS.md`](DECISIONS.md).

## Быстрый старт

Нужен Python 3.11+.

```bash
git clone https://github.com/Arbuz7277/arcoin.git
cd arcoin
pip install -r requirements.txt

# тесты
python -m unittest discover -s tests -t .

# запуск ноды (данные — в папке arcoin-data)
python node.py --datadir данные
```

При первом запуске нода предложит **создать новый кошелёк** или **восстановить его по 24 словам**. Пароль можно передать через переменную `ARCOIN_WALLET_PASSWORD`.

Подключиться к другой ноде:

```bash
python node.py --datadir данные --connect host:port
python node.py --datadir данные --connect ВАШ_АДРЕС.onion:28333
```

Майнить сразу после старта: `--mine wallet` (на первый адрес кошелька) или `--mine АДРЕС`.

## Использование

### Интерактивный кошелёк

```bash
python console.py --datadir данные
```

Баланс, отправка с подтверждением, разблокировка, `tor` (показать onion-адрес), `rescan [N]`.

### CLI (JSON-RPC)

```bash
python cli.py --datadir данные getinfo
python cli.py --datadir данные getbalances
python cli.py --datadir данные getnewaddress
python cli.py --datadir данные sendtoaddress АДРЕС СУММА_В_ARC
python cli.py --datadir данные startmining
python cli.py --datadir данные stopmining
python cli.py --datadir данные stop
```

Токен RPC лежит в `rpc.cookie` внутри папки данных. RPC слушает только localhost и работает без TLS — наружу не открывайте, используйте SSH-туннель.

Кошелёк в ноде по умолчанию **заблокирован**; `--unlock СЕК` оставляет его разблокированным на указанное время после старта.

## Tor и onion-ноды

**Стартовая нода:** `fej3hpskesfpsho6hnrlewacvoy3joqcxxg7hknw72nnq6qshseqovyd.onion:28333` — подключайтесь к ней, если других нод пока нет:

```bash
python node.py --datadir данные --connect fej3hpskesfpsho6hnrlewacvoy3joqcxxg7hknw72nnq6qshseqovyd.onion:28333
```


Ничего настраивать не нужно: нода сама найдёт или скачает Tor (при первом запуске ~15 МБ, проверка SHA-256), поднимет скрытую службу и покажет ваш **onion-адрес** в консоли и в `<datadir>/onion-address.txt`.

| Флаг | Что делает |
|---|---|
| `--tor auto` | по умолчанию: Tor, если доступен |
| `--tor only` | всё только через Tor, IP не раскрывается, прямой порт не открывается |
| `--tor off` | без Tor |
| `--tor-bridge "obfs4 …"` | мосты для сетей, где Tor заблокирован ([bridges.torproject.org](https://bridges.torproject.org)) |
| `--tor-socks HOST:PORT` | использовать уже запущенный Tor (только исходящие) |
| `--no-tor-download` | не скачивать Tor автоматически |

Папка `<datadir>/tor-data/hs` — ключ вашего onion-адреса. Никому не передавайте.

## Восстановление кошелька

```bash
python node.py --datadir данные --restore
```

Введите 24 слова (ввод скрыт) и придумайте пароль для файла. Нода скачает цепь, найдёт адреса с монетами и заблокирует кошелёк. Если баланс неполный — `python console.py` → `rescan 50`. Офлайн-вариант: `python wallet.py restore --datadir данные`.

## Безопасность

- **Сид-фраза и `wallet.json`** — это ваши деньги. Не отправляйте их никому и не публикуйте.
- В `.gitignore` уже исключены кошелёк, ключи, токен RPC, база цепи и папки данных. Проверяйте `git status` перед коммитом.
- Известные ограничения перечислены в `AGENTS.md` (раздел «Долг до итогового релиза»).

## Структура проекта

| Модуль | Назначение |
|---|---|
| `crypto_utils`, `amount`, `serialization` | ключи, адреса, хеши, суммы, бинарные форматы |
| `transactions`, `merkle`, `block`, `genesis` | транзакции (UTXO), дерево Меркла, блоки, генезис |
| `consensus`, `params`, `miner` | правила консенсуса, параметры сети, поиск nonce |
| `blockchain`, `storage`, `mempool` | цепь и реорганизации, SQLite, пул транзакций |
| `node`, `protocol`, `netcrypto`, `netguard` | P2P-нода, сообщения, шифрованный транспорт, баны и лимиты |
| `onion`, `tor` | onion v3, SOCKS5-клиент, управление Tor |
| `wallet`, `rpc`, `mining`, `cli`, `console` | кошелёк, JSON-RPC 2.0, майнинг в ноде, клиент и консоль |
| `tests/` | unittest, сетевые помощники в `tests/netutil.py` |

Импорты плоские (`import crypto_utils as cu`), пакета нет — запускайте скрипты из корня репозитория.

## Документация

- [`CHANGELOG.md`](CHANGELOG.md) — список изменений
- [`DECISIONS.md`](DECISIONS.md) — журнал решений и их обоснования
- [`AGENTS.md`](AGENTS.md) — инварианты, ловушки и дорожная карта (для нейросетей и новых разработчиков; прочтите перед правками)

## Лицензия

[MIT](LICENSE) © 2026 arbuz
