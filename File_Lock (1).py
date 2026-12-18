#!/usr/bin/env python3
"""
File Lock — Workora Cyber Security Task 4
A standalone command-line file protection utility.

Requires: Python 3.10+ and `pip install cryptography`

Commands:
  python File_Lock.py lock FILE
  python File_Lock.py unlock FILE.enc
  python File_Lock.py info FILE.enc

Passwords are prompted securely (not echoed and not stored in command history).
The original file is never overwritten by the lock operation.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import secrets
import struct
import sys
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    raise SystemExit("Missing dependency. Install it with: python -m pip install cryptography")

MAGIC = b"FLCK"
VERSION = 1
KDF_PBKDF2_SHA256 = 1
ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 10_000_000
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
HEADER_FORMAT = ">4sBBI16s12s"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_SIZE = 200 * 1024 * 1024
MIN_PASSWORD = 8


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
        return f"{size:,} bytes"
    for unit in ("KB", "MB", "GB"):
        size /= 1024
        if size < 1024 or unit == "GB":
            return f"{size:.1f} {unit}"
    return f"{size:.1f} GB"


def read_limited(path, limit: int = MAX_SIZE) -> bytes:
    path = Path(path)
    size = path.stat().st_size
    if size > limit:
        raise ValueError(f"{path.name} is {human_size(size)}: File Lock handles files up to {human_size(limit)}")
    return path.read_bytes()


def derive_key(password: str, salt: bytes, iterations: int = ITERATIONS) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("password must not be empty")
    if not isinstance(salt, bytes) or len(salt) < SALT_SIZE:
        raise ValueError(f"salt must be at least {SALT_SIZE} bytes")
    if not isinstance(iterations, int) or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError(f"rounds must be from {MIN_ITERATIONS:,} to {MAX_ITERATIONS:,}")
    password_bytes = unicodedata.normalize("NFC", password).encode("utf-8")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=salt, iterations=iterations)
    return kdf.derive(password_bytes)


def make_header(salt: bytes, nonce: bytes, iterations: int = ITERATIONS) -> bytes:
    if not isinstance(salt, bytes) or len(salt) != SALT_SIZE:
        raise ValueError(f"salt must be exactly {SALT_SIZE} bytes")
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be exactly {NONCE_SIZE} bytes")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError(f"rounds must be from {MIN_ITERATIONS:,} to {MAX_ITERATIONS:,}")
    return struct.pack(HEADER_FORMAT, MAGIC, VERSION, KDF_PBKDF2_SHA256, iterations, salt, nonce)


def read_header(data: bytes) -> Header:
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4 or bytes(data[:4]) != MAGIC:
        raise ValueError("this is not a File Lock file")
    if len(data) < HEADER_SIZE + TAG_SIZE:
        raise ValueError("the file is cut short")
    magic, version, kdf, iterations, salt, nonce = struct.unpack_from(HEADER_FORMAT, data)
    if version != VERSION:
        raise ValueError(f"the file uses format {version}, and this File Lock reads format {VERSION}")
    if kdf != KDF_PBKDF2_SHA256:
        raise ValueError(f"unknown key method {kdf}")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError(f"the header asks for {iterations:,} rounds: it was changed")
    return Header(version, kdf, iterations, salt, nonce)


def encrypt_bytes(plain: bytes, password: str, iterations: int = ITERATIONS) -> bytes:
    if not isinstance(plain, bytes):
        raise TypeError("plain must be bytes")
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    header = make_header(salt, nonce, iterations)
    key = derive_key(password, salt, iterations)
    return header + AESGCM(key).encrypt(nonce, plain, header)


def decrypt_bytes(data: bytes, password: str) -> bytes:
    header = read_header(data)
    header_bytes = bytes(data[:HEADER_SIZE])
    key = derive_key(password, header.salt, header.iterations)
    try:
        return AESGCM(key).decrypt(header.nonce, bytes(data[HEADER_SIZE:]), header_bytes)
    except InvalidTag:
        raise DecryptError("the password is wrong, or the file was changed after it was locked") from None


def write_atomic(path, data: bytes, overwrite: bool = False) -> None:
    path = Path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(path)
    part = path.with_name(path.name + ".part")
    try:
        with open(part, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(part, path)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def lock_file(src, dest, password: str, iterations: int = ITERATIONS, overwrite: bool = False) -> dict:
    plain = read_limited(src)
    encrypted = encrypt_bytes(plain, password, iterations)
    write_atomic(dest, encrypted, overwrite)
    return {"size": len(plain), "locked_size": Path(dest).stat().st_size, "sha256": sha256_hex(plain)}


def unlock_file(src, dest, password: str, overwrite: bool = False) -> dict:
    locked = read_limited(src, MAX_SIZE + HEADER_SIZE + TAG_SIZE)
    plain = decrypt_bytes(locked, password)  # authenticate fully before writing anything
    write_atomic(dest, plain, overwrite)
    return {"size": len(plain), "sha256": sha256_hex(plain)}


def get_password(confirm: bool = False) -> str:
    password = getpass.getpass("Password: ")
    if confirm:
        if getpass.getpass("Again:    ") != password:
            raise ValueError("the two passwords are different")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"use a password of at least {MIN_PASSWORD} characters; four or more words are best")
    return password


def cmd_lock(args) -> int:
    src = Path(args.file)
    dest = Path(args.out) if args.out else src.with_name(src.name + ".enc")
    password = get_password(confirm=True)
    start = time.perf_counter()
    done = lock_file(src, dest, password, args.rounds, args.force)
    elapsed = time.perf_counter() - start
    print(f"Locked {src} ({human_size(done['size'])}) into {dest} ({human_size(done['locked_size'])})")
    print(f"  Key       PBKDF2-HMAC-SHA256, {args.rounds:,} rounds, a new random salt ({elapsed:.2f} s)")
    print(f"  Cipher    AES-256-GCM, a new random nonce, a {TAG_SIZE}-byte tag")
    print(f"  SHA-256   {done['sha256']}")
    print("The original is still there: keep it until the locked copy opens.")
    return 0


def cmd_unlock(args) -> int:
    src = Path(args.file)
    dest = Path(args.out) if args.out else (src.with_suffix("") if src.suffix == ".enc"
                                             else src.with_name(src.name + ".unlocked"))
    password = get_password()
    done = unlock_file(src, dest, password, args.force)
    print(f"Unlocked {src} into {dest} ({human_size(done['size'])})")
    print("  Tag       matched: the password is right and nothing was changed")
    print(f"  SHA-256   {done['sha256']}")
    return 0


def cmd_info(args) -> int:
    src = Path(args.file)
    with open(src, "rb") as f:
        h = read_header(f.read(HEADER_SIZE + TAG_SIZE))
    print(f"{src.as_posix()}: a File Lock file, format {h.version}")
    print(f"  Key       PBKDF2-HMAC-SHA256, {h.iterations:,} rounds")
    print(f"  Salt      {h.salt.hex()} ({len(h.salt)} bytes)")
    print(f"  Nonce     {h.nonce.hex()} ({len(h.nonce)} bytes)")
    print(f"  Data      {src.stat().st_size - HEADER_SIZE - TAG_SIZE:,} locked bytes and a {TAG_SIZE}-byte tag")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="File Lock: password-based file encryption and integrity checking.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("lock", "encrypt a file into FILE.enc"),
                            ("unlock", "decrypt an authenticated .enc file"),
                            ("info", "show the encrypted file header without a password")):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("file")
        if name != "info":
            cmd.add_argument("-o", "--out", help="output path")
            cmd.add_argument("--force", action="store_true", help="replace output if it exists")
        if name == "lock":
            cmd.add_argument("--rounds", type=int, default=ITERATIONS,
                             help=f"PBKDF2 rounds (default {ITERATIONS:,})")
    args = parser.parse_args(argv)
    try:
        if args.command == "lock":
            return cmd_lock(args)
        if args.command == "unlock":
            return cmd_unlock(args)
        return cmd_info(args)
    except DecryptError as err:
        print(f"Cannot unlock: {str(err).rstrip('.')}.")
    except FileExistsError:
        print(f"Not saved: output already exists. Choose another name with -o, or add --force.")
    except FileNotFoundError as err:
        print(f"Cannot {args.command}: there is no file at {Path(err.filename or args.file)}")
    except OSError as err:
        print(f"Cannot {args.command}: {err.strerror or str(err)}")
    except ValueError as err:
        print(f"Cannot {args.command}: {str(err).rstrip('.')}.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
