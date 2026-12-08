# ClipVault

> **Guide & Preview:** [amarnl.github.io/guides/clipvault.html](https://amarnl.github.io/guides/clipvault.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (pure Python 3.12 stdlib, zero external dependencies)

Local-first, encrypted clipboard history & snippet vault — zero cloud, with auto-expiry TTL for sensitive copies (passwords, tokens, commands).

## Features

- Encrypted JSON vault using PBKDF2-HMAC-SHA256 + XOR-CTR (SHA-256) + HMAC-SHA256 authentication
- Full snippet lifecycle: `add`, `get`, `list`, `search`, `remove`, `export`
- Optional TTL auto-expiry (`--ttl`), tags (`--tags`), and pinned snippets (`--pin`)
- Atomic vault writes and configurable vault path (`--vault` or `CLIPVAULT_VAULT`)

## Usage

Add a snippet with tags and a 120-second TTL:

```bash
python -m src.main add "my-api-token" --name api-key --tags dev,auth --ttl 120 --pin
```

List active snippets:

```bash
python -m src.main list
```

Retrieve a snippet by name or ID:

```bash
python -m src.main get api-key
```

Search snippets:

```bash
python -m src.main search token
```

Remove a snippet or export the vault:

```bash
python -m src.main remove api-key
python -m src.main export -o snippets.json
```

## Running Tests

```bash
python -m unittest discover -s tests
```
