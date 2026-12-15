"""Format-preserving encryption leg (FF3).

New in this project. The `cryptography` package does not ship FF3,
so this leg uses the `ff3` package (pip-installable, verified
against the NIST FF3 test vectors in the test suite) on top of
AES. FF3 encrypts a digit string into a digit string of the same
length, so a card number still looks like a card number and an SSN
still looks like an SSN to anything downstream that validates
format, while the digits themselves are ciphertext.

Separators are preserved: only the digits are encrypted, dashes and
spaces stay in place. FF3 over radix 10 needs at least 6 digits and
at most 56, which covers cards (14 to 19 digits) and SSNs (9
digits) but rejects short codes; that rejection is by design.

The key is generated once per vault directory and kept in a file
with mode 0600 next to the vault. The tweak is a fixed public
constant, as FF3 intends: the tweak is not secret, the key is.
"""
from __future__ import annotations

import os
import re

from ff3 import FF3Cipher

DEFAULT_TWEAK = "D8E7920AFA330A73"

# NIST FF3 test vector (AES-128). The test suite asserts this.
NIST_KEY = "EF4359D8D580AA4F7F036D6F04FC6A94"
NIST_TWEAK = "D8E7920AFA330A73"
NIST_PLAINTEXT = "890121234567890000"
NIST_CIPHERTEXT = "750918814058654607"

_MIN_DIGITS = 6
_MAX_DIGITS = 56


class FormatPreserving:
    """FF3 encryption over digit strings, separators preserved."""

    def __init__(self, key_hex, tweak_hex=DEFAULT_TWEAK):
        if len(bytes.fromhex(key_hex)) not in (16, 24, 32):
            raise ValueError("FPE key must be 128, 192 or 256 bits")
        self.key_hex = key_hex
        self.tweak_hex = tweak_hex
        self._cipher = FF3Cipher(key_hex, tweak_hex)

    @classmethod
    def load_or_create(cls, key_path, tweak_hex=DEFAULT_TWEAK):
        """Load the FPE key from a file, or generate and store one."""
        key_path = os.path.abspath(key_path)
        directory = os.path.dirname(key_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        if os.path.exists(key_path):
            with open(key_path, "r", encoding="utf-8") as f:
                key_hex = f.read().strip()
        else:
            key_hex = os.urandom(16).hex()
            try:
                fd = os.open(key_path,
                           os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                # Lost the race: another process created the key.
                with open(key_path, "r", encoding="utf-8") as f:
                    key_hex = f.read().strip()
            else:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(key_hex)
        return cls(key_hex, tweak_hex)

    def encrypt_digits(self, value):
        """Encrypt the digits of a value, keeping separators in place."""
        digits = re.sub(r"\D", "", value)
        if not _MIN_DIGITS <= len(digits) <= _MAX_DIGITS:
            raise ValueError(
                f"FPE needs {_MIN_DIGITS} to {_MAX_DIGITS} digits, "
                f"got {len(digits)}")
        encrypted = self._cipher.encrypt(digits)
        out = []
        pos = 0
        for ch in value:
            if ch.isdigit():
                out.append(encrypted[pos])
                pos += 1
            else:
                out.append(ch)
        return "".join(out)

    def decrypt_digits(self, value):
        """Decrypt the digits of a value, keeping separators in place."""
        digits = re.sub(r"\D", "", value)
        if not _MIN_DIGITS <= len(digits) <= _MAX_DIGITS:
            raise ValueError(
                f"FPE needs {_MIN_DIGITS} to {_MAX_DIGITS} digits, "
                f"got {len(digits)}")
        decrypted = self._cipher.decrypt(digits)
        out = []
        pos = 0
        for ch in value:
            if ch.isdigit():
                out.append(decrypted[pos])
                pos += 1
            else:
                out.append(ch)
        return "".join(out)
