"""Утилиты: хеши, Base58Check, ключи Ed25519, подпись, адреса."""

from __future__ import annotations

import hashlib
from pathlib import Path

import base58
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DEFAULT_KEY_PATH = Path("private.key")
DEFAULT_VERSION = b"\x00"
CHECKSUM_SIZE = 4
HASH160_SIZE = 20


# ----------------------------------------------------------------- хеши

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def double_sha256(data: bytes) -> bytes:
    return sha256(sha256(data))


def ripemd160(data: bytes) -> bytes:
    """RIPEMD160 с запасным вариантом через pycryptodome (OpenSSL 3 его отключает)."""
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        from Crypto.Hash import RIPEMD160  # pip install pycryptodome

        return RIPEMD160.new(data).digest()


def scrypt(data: bytes, n: int, r: int, p: int, size: int = 32) -> bytes:
    """scrypt, где ``data`` служит и паролем, и солью (как в Litecoin)."""
    return hashlib.scrypt(data, salt=data, n=n, r=r, p=p, dklen=size, maxmem=256 * n * r)


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data))."""
    return ripemd160(sha256(data))


# ------------------------------------------------------------ кодирование

def to_hex(data: bytes) -> str:
    return data.hex()


def from_hex(text: str) -> bytes:
    return bytes.fromhex(text.removeprefix("0x"))


def b58check_encode(payload: bytes, version: bytes = DEFAULT_VERSION) -> str:
    """Base58Check: version + payload + контрольная сумма."""
    data = version + payload
    return base58.b58encode(data + double_sha256(data)[:CHECKSUM_SIZE]).decode()


def b58check_decode(text: str, version_size: int = 1) -> tuple[bytes, bytes]:
    """Возвращает (version, payload). Бросает ValueError при неверной контрольной сумме."""
    raw = base58.b58decode(text)
    data, checksum = raw[:-CHECKSUM_SIZE], raw[-CHECKSUM_SIZE:]
    if double_sha256(data)[:CHECKSUM_SIZE] != checksum:
        raise ValueError("Неверная контрольная сумма")
    return data[:version_size], data[version_size:]


# ------------------------------------------------------------------ ключи

def private_key_from_raw(raw: bytes) -> Ed25519PrivateKey:
    """Ключ из 32 «сырых» байт (seed)."""
    return Ed25519PrivateKey.from_private_bytes(raw)


def private_key_to_raw(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())


def public_key_to_raw(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    """Публичный ключ (32 байта) из приватного или публичного ключа."""
    if isinstance(key, Ed25519PrivateKey):
        key = key.public_key()
    return key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def save_private_key(
    key: Ed25519PrivateKey,
    path: str | Path = DEFAULT_KEY_PATH,
    password: str | None = None,
) -> None:
    """Сохраняет ключ в PEM (при наличии пароля — зашифрованным), права 600."""
    encryption = (
        ser.BestAvailableEncryption(password.encode()) if password else ser.NoEncryption()
    )
    path = Path(path)
    path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, encryption))
    path.chmod(0o600)


def load_private_key(
    path: str | Path = DEFAULT_KEY_PATH,
    password: str | None = None,
) -> Ed25519PrivateKey:
    key = ser.load_pem_private_key(
        Path(path).read_bytes(), password=password.encode() if password else None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError(f"{path} содержит не Ed25519-ключ")
    return key


def load_or_create_private_key(
    path: str | Path = DEFAULT_KEY_PATH,
    password: str | None = None,
) -> Ed25519PrivateKey:
    if Path(path).exists():
        return load_private_key(path, password)
    key = Ed25519PrivateKey.generate()
    save_private_key(key, path, password)
    return key


# ----------------------------------------------------------------- подпись

def verify(public_key: bytes | Ed25519PublicKey, message: bytes, signature: bytes) -> bool:
    """True, если подпись верна. Некорректные ключ/подпись дают False, а не исключение."""
    try:
        if isinstance(public_key, bytes):
            public_key = Ed25519PublicKey.from_public_bytes(public_key)
        public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------------------------ адреса

def make_address(public_key: bytes, version: bytes = DEFAULT_VERSION) -> str:
    """Адрес = Base58Check(version + hash160(public_key))."""
    return b58check_encode(hash160(public_key), version)


def address_to_hash160(address: str, version: bytes = DEFAULT_VERSION) -> bytes:
    """hash160 из адреса. Бросает ValueError, если адрес некорректен."""
    ver, payload = b58check_decode(address, len(version))
    if ver != version or len(payload) != HASH160_SIZE:
        raise ValueError(f"Некорректный адрес: {address!r}")
    return payload


def is_valid_address(address: str, version: bytes = DEFAULT_VERSION) -> bool:
    try:
        address_to_hash160(address, version)
    except ValueError:
        return False
    return True


def address_matches_key(address: str, public_key: bytes) -> bool:
    try:
        return address_to_hash160(address) == hash160(public_key)
    except ValueError:
        return False
