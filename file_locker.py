"""
AES-GCM file locker with streaming encryption/decryption and a tiny header.

File format (all binary):
MAGIC:  5 bytes  b'AFLE1'
KDF:    1 byte   0 = PBKDF2, 1 = Argon2id
SALT:   16 bytes random
NONCE:  12 bytes random (GCM)
DATA:   ciphertext (streamed)
TAG:    16 bytes GCM tag at EOF

Usage (CLI):
  py file_locker.py encrypt -i input.bin [-o output.afle] [--kdf pbkdf2|argon2]
  py file_locker.py decrypt -i input.afle [-o output.bin]

Install dependencies:
  pip install pycryptodome argon2-cffi
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import struct
import sys
from dataclasses import dataclass
from typing import BinaryIO, Optional

try:
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes
    from Crypto.Protocol.KDF import PBKDF2
    from Crypto.Hash import SHA256
except Exception as exc:  # pragma: no cover - import-time error path
    raise SystemExit(
        "PyCryptodome is required. Install with: pip install pycryptodome"
    ) from exc

# Argon2 is optional (enabled when argon2-cffi is available)
try:  # pragma: no cover - optional dependency
    from argon2.low_level import Type as Argon2Type, hash_secret_raw

    HAVE_ARGON2 = True
except Exception:  # pragma: no cover - optional dependency missing
    HAVE_ARGON2 = False


MAGIC = b"AFLE1"
KDF_PBKDF2 = 0
KDF_ARGON2ID = 1
HEADER_STRUCT = struct.Struct("!5sB16s12s")  # magic,kdf,salt,nonce
HEADER_SIZE = HEADER_STRUCT.size  # 5 + 1 + 16 + 12 = 34
TAG_SIZE = 16
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB


@dataclass
class KdfParams:
    kind: int  # KDF_PBKDF2 or KDF_ARGON2ID
    pbkdf2_iters: int = 600_000
    argon2_time_cost: int = 3
    argon2_memory_kib: int = 64 * 1024  # 64 MiB
    argon2_parallelism: int = 2


def _derive_key(password: bytes, salt: bytes, params: KdfParams) -> bytes:
    if params.kind == KDF_PBKDF2:
        return PBKDF2(
            password,
            salt,
            dkLen=32,
            count=params.pbkdf2_iters,
            hmac_hash_module=SHA256,
        )
    elif params.kind == KDF_ARGON2ID:
        if not HAVE_ARGON2:
            raise RuntimeError(
                "Argon2id requested but argon2-cffi is not installed."
            )
        return hash_secret_raw(
            secret=password,
            salt=salt,
            time_cost=params.argon2_time_cost,
            memory_cost=params.argon2_memory_kib,
            parallelism=params.argon2_parallelism,
            hash_len=32,
            type=Argon2Type.ID,
        )
    else:
        raise ValueError("Unknown KDF kind")


def _read_exact(fp: BinaryIO, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = fp.read(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _format_default_out(path: str, mode: str) -> str:
    if mode == "encrypt":
        return path + ".afle"
    else:
        if path.lower().endswith(".afle"):
            return path[: -len(".afle")]
        return path + ".dec"


def encrypt_file(
    in_path: str,
    out_path: Optional[str] = None,
    password: Optional[str] = None,
    *,
    kdf: str = "pbkdf2",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    pbkdf2_iters: int = 600_000,
    argon2_time_cost: int = 3,
    argon2_memory_kib: int = 64 * 1024,
    argon2_parallelism: int = 2,
    overwrite: bool = False,
) -> str:
    if out_path is None:
        out_path = _format_default_out(in_path, "encrypt")
    if not overwrite and os.path.exists(out_path):
        raise FileExistsError(f"Output exists: {out_path}")

    if password is None:
        password = getpass.getpass("Password: ")
    if not password:
        raise ValueError("Empty password not allowed")
    pw_bytes = password.encode("utf-8")

    kdf_kind = KDF_PBKDF2 if kdf.lower() == "pbkdf2" else KDF_ARGON2ID
    params = KdfParams(
        kind=kdf_kind,
        pbkdf2_iters=pbkdf2_iters,
        argon2_time_cost=argon2_time_cost,
        argon2_memory_kib=argon2_memory_kib,
        argon2_parallelism=argon2_parallelism,
    )

    salt = get_random_bytes(16)
    key = _derive_key(pw_bytes, salt, params)
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    header = HEADER_STRUCT.pack(MAGIC, kdf_kind, salt, nonce)

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        fout.write(header)
        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break
            enc = cipher.encrypt(chunk)
            fout.write(enc)
        tag = cipher.digest()
        fout.write(tag)

    return out_path


def decrypt_file(
    in_path: str,
    out_path: Optional[str] = None,
    password: Optional[str] = None,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overwrite: bool = False,
) -> str:
    file_size = os.path.getsize(in_path)
    if file_size < HEADER_SIZE + TAG_SIZE:
        raise ValueError("Input too small to be a valid AFLE file")

    if out_path is None:
        out_path = _format_default_out(in_path, "decrypt")
    if not overwrite and os.path.exists(out_path):
        raise FileExistsError(f"Output exists: {out_path}")

    if password is None:
        password = getpass.getpass("Password: ")
    if not password:
        raise ValueError("Empty password not allowed")
    pw_bytes = password.encode("utf-8")

    with open(in_path, "rb") as fin:
        header = _read_exact(fin, HEADER_SIZE)
        if len(header) != HEADER_SIZE:
            raise ValueError("Truncated header")
        magic, kdf_kind, salt, nonce = HEADER_STRUCT.unpack(header)
        if magic != MAGIC:
            raise ValueError("Bad magic: not an AFLE1 file")

        params = KdfParams(kind=int(kdf_kind))
        key = _derive_key(pw_bytes, salt, params)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

        # Ciphertext ends TAG_SIZE bytes before EOF
        data_end = file_size - TAG_SIZE
        remaining = data_end - HEADER_SIZE
        if remaining < 0:
            raise ValueError("Corrupt file: negative data length")

        tmp_path = out_path + ".partial"
        try:
            with open(tmp_path, "wb") as fout:
                read_total = 0
                while remaining > 0:
                    to_read = min(chunk_size, remaining)
                    chunk = _read_exact(fin, to_read)
                    if len(chunk) != to_read:
                        raise ValueError(
                            f"Unexpected EOF in ciphertext (wanted {to_read} bytes, got {len(chunk)} at offset {HEADER_SIZE + read_total} of {data_end})"
                        )
                    read_total += len(chunk)
                    remaining -= len(chunk)
                    dec = cipher.decrypt(chunk)
                    fout.write(dec)
                tag = _read_exact(fin, TAG_SIZE)
                if len(tag) != TAG_SIZE:
                    raise ValueError("Truncated tag")
                # Verify authentication tag (raises ValueError on failure)
                cipher.verify(tag)
            # Auth OK; move into place
            os.replace(tmp_path, out_path)
        except Exception:
            # Clean up partial output on any failure
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            finally:
                raise

    return out_path


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk_size)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Local file locker using AES-GCM with PBKDF2/Argon2id key derivation."
        )
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enc = sub.add_parser("encrypt", help="Encrypt a file to .afle")
    p_enc.add_argument("-i", "--input", required=True)
    p_enc.add_argument("-o", "--output")
    p_enc.add_argument("--password")
    p_enc.add_argument(
        "--kdf",
        choices=["pbkdf2", "argon2"],
        default="pbkdf2",
        help="Key derivation function for new files",
    )
    p_enc.add_argument("--pbkdf2-iters", type=int, default=600_000)
    p_enc.add_argument("--argon2-time", type=int, default=3)
    p_enc.add_argument("--argon2-memory", type=int, default=64 * 1024)
    p_enc.add_argument("--argon2-parallelism", type=int, default=2)
    p_enc.add_argument("--chunk", type=int, default=DEFAULT_CHUNK_SIZE)
    p_enc.add_argument("-f", "--force", action="store_true")

    p_dec = sub.add_parser("decrypt", help="Decrypt an .afle file")
    p_dec.add_argument("-i", "--input", required=True)
    p_dec.add_argument("-o", "--output")
    p_dec.add_argument("--password")
    p_dec.add_argument("--chunk", type=int, default=DEFAULT_CHUNK_SIZE)
    p_dec.add_argument("-f", "--force", action="store_true")

    p_sha = sub.add_parser("sha256", help="Print SHA-256 of a file")
    p_sha.add_argument("path")

    p_ins = sub.add_parser("inspect", help="Inspect AFLE header and sizes")
    p_ins.add_argument("-i", "--input", required=True)

    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    ns = _parse_args(argv or sys.argv[1:])
    try:
        if ns.cmd == "encrypt":
            out = encrypt_file(
                ns.input,
                out_path=ns.output,
                password=ns.password,
                kdf=ns.kdf,
                chunk_size=ns.chunk,
                pbkdf2_iters=ns.pbkdf2_iters,
                argon2_time_cost=ns.argon2_time,
                argon2_memory_kib=ns.argon2_memory,
                argon2_parallelism=ns.argon2_parallelism,
                overwrite=ns.force,
            )
            in_size = os.path.getsize(ns.input)
            out_size = os.path.getsize(out)
            print(f"Encrypted -> {out} (in {in_size} bytes, out {out_size} bytes)")
            return 0
        elif ns.cmd == "decrypt":
            out = decrypt_file(
                ns.input,
                out_path=ns.output,
                password=ns.password,
                chunk_size=ns.chunk,
                overwrite=ns.force,
            )
            in_size = os.path.getsize(ns.input)
            out_size = os.path.getsize(out)
            print(f"Decrypted -> {out} (in {in_size} bytes, out {out_size} bytes)")
            return 0
        elif ns.cmd == "sha256":
            print(sha256_file(ns.path))
            return 0
        elif ns.cmd == "inspect":
            in_path = ns.input
            size = os.path.getsize(in_path)
            with open(in_path, "rb") as f:
                header = _read_exact(f, HEADER_SIZE)
                if len(header) != HEADER_SIZE:
                    print("Header: truncated", file=sys.stderr)
                    return 1
                magic, kdf_kind, salt, nonce = HEADER_STRUCT.unpack(header)
                print(f"File size: {size}")
                print(f"Magic: {magic!r}")
                print(f"KDF: {'PBKDF2' if kdf_kind==KDF_PBKDF2 else 'Argon2id' if kdf_kind==KDF_ARGON2ID else kdf_kind}")
                print(f"Salt: {salt.hex()}")
                print(f"Nonce: {nonce.hex()}")
                if magic != MAGIC:
                    print("Not an AFLE1 file", file=sys.stderr)
                    return 2
                data_end = size - TAG_SIZE
                data_len = data_end - HEADER_SIZE
                print(f"Ciphertext length (expected): {data_len}")
                # Probe how many bytes we can actually read
                read_pos = f.tell()
                can_read = 0
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    can_read += len(chunk)
                print(f"Ciphertext length (readable): {can_read}")
                if can_read != data_len:
                    print("WARNING: readable ciphertext differs from expected (truncation)", file=sys.stderr)
            return 0
    except KeyboardInterrupt:
        print("Aborted", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
