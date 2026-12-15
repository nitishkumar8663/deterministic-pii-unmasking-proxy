"""Token vault: deterministic UUID per PII value, SQLite, encrypted.

New in this project. The vault is the protection boundary: the
cloud-bound payload carries UUID tokens only, and the mapping back
to the original value lives here, on the box, never leaves it.

Determinism: the token for a value is UUIDv5 over a fixed namespace
plus the entity type and a normalised form of the value, so the same
value always maps to the same token, in every session. That keeps
co-reference intact (the same person keeps the same token across
sentences) and makes redaction reproducible. Tokens are
pseudonymous, not anonymous: anyone holding a token and a candidate
value can recompute the token, so the vault file and its key are
the boundary and must stay on the box.

Storage: the original value is stored Fernet-encrypted (AES-128 in
CBC mode with HMAC, via the `cryptography` library) under a key kept
in a separate file with mode 0600. The SQLite file itself never
contains a plaintext PII value. The same table also holds the
format-preserving leg: for FPE mode the token is the ciphertext
itself, and the row maps it back to the plaintext.
"""
from __future__ import annotations

import os
import re
import sqlite3
import uuid

from cryptography.fernet import Fernet

# Fixed namespace, so tokens are stable across processes and restarts.
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_DNS, "spark.fde.project06.pii-vault")

# Entities whose values are numbers: normalise to digits only, so
# "4111 1111 1111 1111" and "4111111111111111" map to one token.
_DIGIT_ENTITIES = frozenset({
    "CARD_NO", "SSN", "PHONE_UK", "NHS_NO", "SORT_CODE",
    "ACCOUNT_NO", "PASSPORT_UK",
})


def normalize(entity, value):
    """Normal form of a value for token derivation."""
    if entity in _DIGIT_ENTITIES:
        return re.sub(r"\D", "", value)
    if entity == "EMAIL":
        return value.strip().lower()
    return value.strip()


def token_for(entity, value):
    """Deterministic UUID token for one (entity, value) pair."""
    return str(uuid.uuid5(NAMESPACE, entity + "\x00" + normalize(entity, value)))


class TokenVault:
    """SQLite-backed token store with Fernet-encrypted values."""

    def __init__(self, path, key_path=None):
        self.path = os.path.abspath(path)
        self.key_path = os.path.abspath(
            key_path or (self.path + ".key"))
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._fernet = Fernet(self._load_or_create_key())
        self._conn = sqlite3.connect(self.path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS tokens ("
            " token TEXT PRIMARY KEY,"
            " entity TEXT NOT NULL,"
            " mode TEXT NOT NULL,"
            " value BLOB NOT NULL,"
            " created_at TEXT NOT NULL"
            " DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')))")
        self._conn.commit()

    def _load_or_create_key(self):
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as f:
                return f.read().strip()
        key = Fernet.generate_key()
        with open(self.key_path, "wb") as f:
            f.write(key)
        os.chmod(self.key_path, 0o600)
        return key

    def tokenize(self, entity, value):
        """Store a value and return its deterministic UUID token."""
        token = token_for(entity, value)
        blob = self._fernet.encrypt(value.encode("utf-8"))
        self._conn.execute(
            "INSERT OR IGNORE INTO tokens (token, entity, mode, value)"
            " VALUES (?, ?, 'uuid', ?)", (token, entity, blob))
        self._conn.commit()
        return token

    def tokenize_fpe(self, entity, ciphertext, plaintext):
        """Store an FPE ciphertext mapping back to its plaintext.

        The token here is the ciphertext itself. The row is what the
        post-flight proxy uses to recognise and decrypt it.
        """
        blob = self._fernet.encrypt(plaintext.encode("utf-8"))
        self._conn.execute(
            "INSERT OR IGNORE INTO tokens (token, entity, mode, value)"
            " VALUES (?, ?, 'fpe', ?)", (ciphertext, entity, blob))
        self._conn.commit()
        return ciphertext

    def lookup(self, token):
        """Return the original value for a token, or None."""
        row = self._conn.execute(
            "SELECT value FROM tokens WHERE token = ?", (token,)).fetchone()
        if row is None:
            return None
        return self._fernet.decrypt(row[0]).decode("utf-8")

    def fpe_tokens(self):
        """All FPE ciphertext tokens currently stored."""
        rows = self._conn.execute(
            "SELECT token FROM tokens WHERE mode = 'fpe'").fetchall()
        return [row[0] for row in rows]

    def count(self):
        """Number of distinct tokens stored."""
        row = self._conn.execute("SELECT COUNT(*) FROM tokens").fetchone()
        return row[0]

    def close(self):
        self._conn.close()
