# AES File Locker

Local-only file encryption tool and minimal desktop app. Drag in a file (or use the CLI), enter a password, get an encrypted output. Same for decrypt. No servers, no telemetry. If you lose the password, the data is gone by design.

## Features
- AES-GCM (authenticated encryption) with per-file 16-byte salt and 12-byte nonce
- KDF: PBKDF2-HMAC-SHA256 (default) or Argon2id (if `argon2-cffi` installed)
- Streams in chunks for big files (low RAM usage)
- Tiny header format to record parameters; tag stored at EOF
- CLI core (`file_locker.py`) and simple Tkinter GUI (`locker_gui.py`)

## Install
- Python 3.9+ recommended
- `pip install -r requirements.txt`
  - Includes: `pycryptodome`, `argon2-cffi` (optional), `pytest`

## Quick Start (CLI)
- Encrypt: `python file_locker.py encrypt -i path/to/file -f`
- Decrypt: `python file_locker.py decrypt -i path/to/file.afle -f`
- Choose KDF: add `--kdf argon2` (default is `pbkdf2`)
- SHA-256: `python file_locker.py sha256 path/to/file`
- Inspect AFLE file: `python file_locker.py inspect -i path/to/file.afle`

Examples:
- `python file_locker.py encrypt -i secrets.txt --kdf argon2`
- `python file_locker.py decrypt -i secrets.txt.afle`

## GUI
- Run: `python locker_gui.py`
- Pick a file, enter password, click Encrypt or Decrypt
- Shows sizes, confirms overwrite, and can copy SHA-256 of output

## Minimal File Format
- MAGIC: 5 bytes `b'AFLE1'`
- KDF: 1 byte (`0 = PBKDF2`, `1 = Argon2id`)
- SALT: 16 bytes (random)
- NONCE: 12 bytes (random, GCM)
- DATA: ciphertext (streamed)
- TAG: 16 bytes GCM tag at EOF

Size rule: `encrypted_size = plaintext_size + 34(header) + 16(tag) = plaintext_size + 50`.

## Security Notes
- Authenticated decryption: tamper or wrong password fails verification and partial output is deleted
- Unique salt + nonce per file; never reuse nonces with GCM
- Passwords are not recoverable. Use a strong passphrase and store it safely

## Troubleshooting
- Unexpected EOF in ciphertext: file is truncated/corrupted or blocked by sync/AV tools. Check sizes and run `inspect`. Move file to a local, unsynced folder and retry.
- Wrong password/tamper: authentication will fail (e.g., “MAC check failed”). Try again with the correct password.
- Verify sizes: `M == N + 50` for `.afle` vs original.
