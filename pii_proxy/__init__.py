"""Deterministic PII unmasking proxy.

Pre-flight redaction (PII and secrets swapped for deterministic
UUID tokens, or format-preserving ciphertext for cards and SSNs),
a token vault (SQLite, Fernet-encrypted values), a format-preserving
encryption leg (FF3), an append-only audit log with a SHA-256 hash
chain, and a dispatcher wrapper so every outbound call passes the
pre-flight proxy and every inbound reply passes the post-flight
proxy.
"""

from .audit import AuditLog
from .dispatcher import DispatcherClient, DispatcherError
from .fpe import FormatPreserving
from .proxy import PostFlightProxy, PreFlightProxy
from .vault import TokenVault, token_for

__all__ = [
    "AuditLog",
    "DispatcherClient",
    "DispatcherError",
    "FormatPreserving",
    "PostFlightProxy",
    "PreFlightProxy",
    "TokenVault",
    "token_for",
]

__version__ = "0.1.0"
