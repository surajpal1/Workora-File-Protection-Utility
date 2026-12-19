
"""filecrypt.py: locks files with AES-256-GCM and PBKDF2."""
from __future__ import annotations

import hashlib
import os
import secrets
import struct
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b'FLCK'
VERSION = 1
KDF_PBKDF2_SHA256 = 1
ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 10_000_000
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
HEADER_SIZE = 4 + 1 + 1 + 4 + SALT_SIZE + NONCE_SIZE
MAX_SIZE = 200 * 1024 * 1024


@dataclass
class Header:
    version: int
    kdf: int
    iterations: int
    salt: bytes
    nonce: bytes


class DecryptError(Exception):
    """Wrong password or modified encrypted file."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def human_size(size: int) -> str:
    if size < 1024:
        return f'{size:,} bytes'
    for unit in ('KB', 'MB', 'GB'):
        size /= 1024
        if size < 1024 or unit == 'GB':
            return f'{size:.1f} {unit}'


def read_limited(path, limit: int = MAX_SIZE) -> bytes:
    path = Path(path)
    size = path.stat().st_size
    if size > limit:
        raise ValueError(
            f'{path.name} is {human_size(size)}: File Lock handles files up to {human_size(limit)}'
        )
    return path.read_bytes()


# TODO 1
def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Password cannot be empty.")
    if len(salt) < SALT_SIZE:
        raise ValueError("Salt is too short.")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("Invalid PBKDF2 iteration count.")

    password = unicodedata.normalize('NFC', password)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations
    )
    return kdf.derive(password.encode('utf-8'))


# TODO 2
def make_header(salt: bytes, nonce: bytes, iterations: int = ITERATIONS) -> bytes:
    if len(salt) != SALT_SIZE:
        raise ValueError("Salt must be 16 bytes.")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("Nonce must be 12 bytes.")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("Invalid PBKDF2 iteration count.")

    return struct.pack(
        '>4sBBI16s12s',
        MAGIC,
        VERSION,
        KDF_PBKDF2_SHA256,
        iterations,
        salt,
        nonce
    )


# TODO 3
def read_header(data: bytes) -> Header:
    if not data.startswith(MAGIC):
        raise ValueError("Not a File Lock file: bad magic.")
    if len(data) < HEADER_SIZE + TAG_SIZE:
        raise ValueError("File is too short or incomplete.")

    magic, version, kdf, iterations, salt, nonce = struct.unpack_from(
        '>4sBBI16s12s', data, 0
    )

    if version != VERSION:
        raise ValueError("Unsupported file version.")
    if kdf != KDF_PBKDF2_SHA256:
        raise ValueError("Unsupported key derivation method.")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("Invalid PBKDF2 iteration count.")

    return Header(version, kdf, iterations, salt, nonce)


# TODO 4
def encrypt_bytes(plain: bytes, password: str, iterations: int = ITERATIONS) -> bytes:
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    header = make_header(salt, nonce, iterations)
    key = derive_key(password, salt, iterations)
    encrypted = AESGCM(key).encrypt(nonce, plain, header)
    return header + encrypted


# TODO 5
def decrypt_bytes(data: bytes, password: str) -> bytes:
    header_info = read_header(data)
    header = data[:HEADER_SIZE]
    key = derive_key(
        password,
        header_info.salt,
        header_info.iterations
    )

    try:
        return AESGCM(key).decrypt(
            header_info.nonce,
            data[HEADER_SIZE:],
            header
        )
    except InvalidTag as exc:
        raise DecryptError(
            "Wrong password or file was changed. Integrity verification failed."
        ) from exc


# TODO 6
def write_atomic(path, data: bytes, overwrite: bool = False) -> None:
    path = Path(path)
    part = Path(str(path) + '.part')

    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} already exists.")

    try:
        with open(part, 'xb') as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        if path.exists() and not overwrite:
            raise FileExistsError(f"{path} already exists.")

        os.replace(part, path)

    except Exception:
        if part.exists():
            part.unlink()
        raise


# Whole-file functions
def lock_file(src, dest, password: str, iterations: int = ITERATIONS, overwrite: bool = False) -> dict:
    plain = read_limited(src)
    write_atomic(dest, encrypt_bytes(plain, password, iterations), overwrite)
    return {
        'size': len(plain),
        'locked_size': Path(dest).stat().st_size,
        'sha256': sha256_hex(plain)
    }


def unlock_file(src, dest, password: str, overwrite: bool = False) -> dict:
    plain = decrypt_bytes(
        read_limited(src, MAX_SIZE + HEADER_SIZE + TAG_SIZE),
        password
    )
    write_atomic(dest, plain, overwrite)
    return {
        'size': len(plain),
        'sha256': sha256_hex(plain)
    }
