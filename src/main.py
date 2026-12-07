"""ClipVault — Local-first encrypted clipboard & snippet vault CLI."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

MAGIC = b"CLIPVLT1"
SALT_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 32
DEFAULT_ITERATIONS = 200_000
HEADER_PREFIX_SIZE = len(MAGIC) + 4 + SALT_SIZE + NONCE_SIZE


def default_vault_path() -> Path:
    env_path = os.environ.get("CLIPVAULT_VAULT")
    if env_path:
        return Path(env_path)
    return Path.home() / ".clipvault" / "vault.enc"


def derive_keys(password: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    """Derive 32-byte encryption key and 32-byte MAC key via PBKDF2-HMAC-SHA256."""
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=64,
    )
    return derived[:32], derived[32:]


def xor_ctr_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt data using SHA-256 in counter mode."""
    out = bytearray(len(data))
    block_count = (len(data) + 31) // 32
    offset = 0
    for counter in range(block_count):
        keystream = hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        chunk = data[offset : offset + 32]
        for idx, byte in enumerate(chunk):
            out[offset + idx] = byte ^ keystream[idx]
        offset += len(chunk)
    return bytes(out)


def _prune_expired(entries: list[dict[str, Any]], now: float | None = None) -> tuple[list[dict[str, Any]], bool]:
    current = time.time() if now is None else now
    kept = [e for e in entries if e.get("expires_at") is None or e["expires_at"] > current]
    return kept, len(kept) != len(entries)


def load_vault(vault_path: Path, password: str, now: float | None = None) -> list[dict[str, Any]]:
    """Load, authenticate, decrypt, and prune expired entries from the vault."""
    if not vault_path.exists():
        return []
    blob = vault_path.read_bytes()
    if len(blob) < HEADER_PREFIX_SIZE + TAG_SIZE:
        raise ValueError("Vault file is corrupted or truncated.")
    if not blob.startswith(MAGIC):
        raise ValueError("Invalid ClipVault file header.")

    iterations = struct.unpack(">I", blob[len(MAGIC) : len(MAGIC) + 4])[0]
    if iterations < 1:
        raise ValueError("Invalid KDF iteration count.")

    salt_start = len(MAGIC) + 4
    nonce_start = salt_start + SALT_SIZE
    salt = blob[salt_start:nonce_start]
    nonce = blob[nonce_start:HEADER_PREFIX_SIZE]
    ciphertext = blob[HEADER_PREFIX_SIZE:-TAG_SIZE]
    tag = blob[-TAG_SIZE:]

    enc_key, mac_key = derive_keys(password, salt, iterations)
    expected_tag = hmac.new(mac_key, blob[:-TAG_SIZE], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Authentication failed: wrong password or tampered vault.")

    plaintext = xor_ctr_crypt(enc_key, nonce, ciphertext)
    data = json.loads(plaintext.decode("utf-8"))
    entries = data.get("entries", [])
    kept, _ = _prune_expired(entries, now=now)
    return kept


def save_vault(
    vault_path: Path,
    entries: list[dict[str, Any]],
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
) -> None:
    """Encrypt and atomically write the vault with an HMAC-SHA256 tag."""
    if not password:
        raise ValueError("Password must not be empty.")

    payload = json.dumps({"version": 1, "entries": entries}, ensure_ascii=False).encode("utf-8")
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    enc_key, mac_key = derive_keys(password, salt, iterations)
    ciphertext = xor_ctr_crypt(enc_key, nonce, payload)

    header = MAGIC + struct.pack(">I", iterations) + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    blob = header + ciphertext + tag

    vault_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(vault_path.parent), prefix=".clipvault_")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
        os.replace(tmp_name, vault_path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def add_entry(
    vault_path: Path,
    password: str,
    content: str,
    name: str | None = None,
    tags: list[str] | None = None,
    ttl_seconds: int | None = None,
    pinned: bool = False,
    now: float | None = None,
    iterations: int = DEFAULT_ITERATIONS,
) -> dict[str, Any]:
    entries = load_vault(vault_path, password, now=now)
    current = time.time() if now is None else now
    entry_id = secrets.token_hex(4)
    entry: dict[str, Any] = {
        "id": entry_id,
        "name": name or f"snippet-{entry_id}",
        "content": content,
        "tags": tags or [],
        "pinned": bool(pinned),
        "created_at": current,
        "expires_at": (current + ttl_seconds) if (ttl_seconds is not None and ttl_seconds > 0) else None,
    }
    entries.append(entry)
    save_vault(vault_path, entries, password, iterations=iterations)
    return entry


def get_entry(vault_path: Path, password: str, identifier: str, now: float | None = None) -> dict[str, Any]:
    entries = load_vault(vault_path, password, now=now)
    for entry in entries:
        if entry["id"] == identifier or entry["name"] == identifier:
            return entry
    raise KeyError(f"Entry not found or expired: {identifier}")


def list_entries(
    vault_path: Path,
    password: str,
    pinned_only: bool = False,
    tag: str | None = None,
    now: float | None = None,
) -> list[dict[str, Any]]:
    entries = load_vault(vault_path, password, now=now)
    if pinned_only:
        entries = [e for e in entries if e.get("pinned")]
    if tag:
        entries = [e for e in entries if tag in e.get("tags", [])]
    return entries


def search_entries(vault_path: Path, password: str, query: str, now: float | None = None) -> list[dict[str, Any]]:
    entries = load_vault(vault_path, password, now=now)
    q = query.lower()
    results = []
    for entry in entries:
        haystack = " ".join(
            [entry.get("name", ""), entry.get("content", ""), " ".join(entry.get("tags", []))]
        ).lower()
        if q in haystack:
            results.append(entry)
    return results


def remove_entry(
    vault_path: Path,
    password: str,
    identifier: str,
    now: float | None = None,
    iterations: int = DEFAULT_ITERATIONS,
) -> dict[str, Any]:
    entries = load_vault(vault_path, password, now=now)
    for idx, entry in enumerate(entries):
        if entry["id"] == identifier or entry["name"] == identifier:
            removed = entries.pop(idx)
            save_vault(vault_path, entries, password, iterations=iterations)
            return removed
    raise KeyError(f"Entry not found: {identifier}")


def export_entries(vault_path: Path, password: str, now: float | None = None) -> str:
    entries = load_vault(vault_path, password, now=now)
    return json.dumps(entries, indent=2, ensure_ascii=False)


def _resolve_password(cli_password: str | None) -> str:
    if cli_password is not None:
        return cli_password
    env_pw = os.environ.get("CLIPVAULT_PASSWORD")
    if env_pw:
        return env_pw
    return getpass.getpass("Vault password: ")


def cmd_add(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password)
        if args.stdin:
            content = sys.stdin.read()
        elif args.text is not None:
            content = args.text
        else:
            print("Error: provide snippet text or --stdin.", file=sys.stderr)
            return 1

        tags = [t.strip() for t in args.tags.split(",") if t.strip()] if args.tags else []
        entry = add_entry(
            vault_path=Path(args.vault),
            password=password,
            content=content,
            name=args.name,
            tags=tags,
            ttl_seconds=args.ttl,
            pinned=args.pin,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Added '{entry['name']}' (id: {entry['id']})")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password)
        entry = get_entry(Path(args.vault), password, args.identifier)
    except (ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(entry, indent=2, ensure_ascii=False))
    else:
        print(entry["content"])
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password)
        entries = list_entries(Path(args.vault), password, pinned_only=args.pinned, tag=args.tag)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        sanitized = [{k: v for k, v in e.items() if k != "content"} for e in entries]
        print(json.dumps(sanitized, indent=2, ensure_ascii=False))
        return 0

    if not entries:
        print("Vault is empty.")
        return 0

    for entry in entries:
        pin_mark = "*" if entry.get("pinned") else " "
        tags_str = f" [{', '.join(entry['tags'])}]" if entry.get("tags") else ""
        ttl_str = ""
        if entry.get("expires_at") is not None:
            rem = max(0, int(entry["expires_at"] - time.time()))
            ttl_str = f" (expires in {rem}s)"
        print(f"{pin_mark} {entry['id']}  {entry['name']}{tags_str}{ttl_str}")
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password)
        entries = search_entries(Path(args.vault), password, args.query)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        sanitized = [{k: v for k, v in e.items() if k != "content"} for e in entries]
        print(json.dumps(sanitized, indent=2, ensure_ascii=False))
        return 0

    if not entries:
        print("No matching entries.")
        return 0

    for entry in entries:
        tags_str = f" [{', '.join(entry['tags'])}]" if entry.get("tags") else ""
        print(f"{entry['id']}  {entry['name']}{tags_str}")
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password)
        removed = remove_entry(Path(args.vault), password, args.identifier)
    except (ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Removed '{removed['name']}' (id: {removed['id']})")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    try:
        password = _resolve_password(args.password)
        payload = export_entries(Path(args.vault), password)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        print(f"Exported vault to '{out_path}'")
    else:
        print(payload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clipvault",
        description="ClipVault — local encrypted clipboard & snippet vault.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--vault",
        default=str(default_vault_path()),
        help="Path to encrypted vault file (default: ~/.clipvault/vault.enc).",
    )
    parser.add_argument("-p", "--password", default=None, help="Vault password (or CLIPVAULT_PASSWORD env).")
    subparsers = parser.add_subparsers(dest="command", required=True)

    add_p = subparsers.add_parser("add", help="Add a snippet to the encrypted vault.")
    add_p.add_argument("text", nargs="?", default=None, help="Snippet text.")
    add_p.add_argument("--stdin", action="store_true", help="Read snippet text from standard input.")
    add_p.add_argument("--name", default=None, help="Optional label/name for the snippet.")
    add_p.add_argument("--tags", default=None, help="Comma-separated tags.")
    add_p.add_argument("--ttl", type=int, default=None, help="Auto-expiry TTL in seconds.")
    add_p.add_argument("--pin", action="store_true", help="Pin this snippet.")
    add_p.set_defaults(func=cmd_add)

    get_p = subparsers.add_parser("get", help="Retrieve a snippet by ID or name.")
    get_p.add_argument("identifier", help="Snippet ID or name.")
    get_p.add_argument("--json", action="store_true", help="Output full entry as JSON.")
    get_p.set_defaults(func=cmd_get)

    list_p = subparsers.add_parser("list", help="List non-expired snippets.")
    list_p.add_argument("--pinned", action="store_true", help="Show only pinned snippets.")
    list_p.add_argument("--tag", default=None, help="Filter by tag.")
    list_p.add_argument("--json", action="store_true", help="Output metadata as JSON.")
    list_p.set_defaults(func=cmd_list)

    search_p = subparsers.add_parser("search", help="Search snippets by name, tag, or content.")
    search_p.add_argument("query", help="Search query.")
    search_p.add_argument("--json", action="store_true", help="Output matching metadata as JSON.")
    search_p.set_defaults(func=cmd_search)

    rm_p = subparsers.add_parser("remove", help="Remove a snippet by ID or name.")
    rm_p.add_argument("identifier", help="Snippet ID or name.")
    rm_p.set_defaults(func=cmd_remove)

    exp_p = subparsers.add_parser("export", help="Export decrypted snippets as JSON.")
    exp_p.add_argument("-o", "--output", default=None, help="Write JSON to file instead of stdout.")
    exp_p.set_defaults(func=cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
