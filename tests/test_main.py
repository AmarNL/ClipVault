"""Unit tests for ClipVault."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from src.main import (
    add_entry,
    export_entries,
    get_entry,
    list_entries,
    remove_entry,
    search_entries,
)


class TestClipVault(unittest.TestCase):
    def test_cli_help(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "src.main", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("ClipVault", result.stdout)
        self.assertIn("add", result.stdout)
        self.assertIn("export", result.stdout)

    def test_full_crud_and_export_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            vault = Path(tmpdir) / "vault.enc"
            pw = "master-secret"

            e1 = add_entry(
                vault,
                pw,
                content="ghp_example_token_123",
                name="github-token",
                tags=["dev", "auth"],
                pinned=True,
                now=1000.0,
                iterations=10_000,
            )
            e2 = add_entry(
                vault,
                pw,
                content="SELECT * FROM users;",
                name="sql-query",
                tags=["db"],
                ttl_seconds=60,
                now=1000.0,
                iterations=10_000,
            )

            self.assertEqual(get_entry(vault, pw, "github-token", now=1010.0)["content"], "ghp_example_token_123")
            self.assertEqual(get_entry(vault, pw, e2["id"], now=1010.0)["name"], "sql-query")

            listed = list_entries(vault, pw, now=1010.0)
            self.assertEqual(len(listed), 2)
            self.assertEqual(len(list_entries(vault, pw, pinned_only=True, now=1010.0)), 1)

            matches = search_entries(vault, pw, "users", now=1010.0)
            self.assertEqual([m["id"] for m in matches], [e2["id"]])

            # TTL expiry removes e2 after 1060.0
            after_expiry = list_entries(vault, pw, now=1070.0)
            self.assertEqual([e["id"] for e in after_expiry], [e1["id"]])

            exported = json.loads(export_entries(vault, pw, now=1070.0))
            self.assertEqual(len(exported), 1)
            self.assertEqual(exported[0]["name"], "github-token")

            removed = remove_entry(vault, pw, "github-token", now=1070.0, iterations=10_000)
            self.assertEqual(removed["id"], e1["id"])
            self.assertEqual(list_entries(vault, pw, now=1070.0), [])

    def test_wrong_password_and_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            vault = Path(tmpdir) / "vault.enc"
            add_entry(vault, "good-pw", content="secret", name="k1", iterations=10_000)

            with self.assertRaises(ValueError):
                list_entries(vault, "bad-pw")

            raw = bytearray(vault.read_bytes())
            raw[-1] ^= 0xFF
            vault.write_bytes(bytes(raw))

            with self.assertRaises(ValueError):
                get_entry(vault, "good-pw", "k1")


if __name__ == "__main__":
    unittest.main()
