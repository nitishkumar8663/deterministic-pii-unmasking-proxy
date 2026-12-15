"""Pre-flight and post-flight proxies.

New in this project. The pre-flight proxy sits between the caller
and any outbound call: it redacts PII and secrets from the text,
swaps each value for a deterministic UUID token (or, for card
numbers and SSNs in FPE mode, a format-preserving ciphertext),
vaults the mapping, and writes an audit entry. The post-flight
proxy sits on the way back: it restores every token it recognises
in the reply to the original value and writes an audit entry.

Nothing leaves the box except the redacted text. The vault and the
audit log are local only. If the vault is unavailable the proxy
raises instead of sending raw text: fail closed, never fail open.
"""
from __future__ import annotations

import re
import time

from .model_leg import (
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    ModelLegError,
    merge_spans,
    query_model_spans,
)
from .patterns import Span, find_spans
from .secrets import find_secret_spans

UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class Redaction:
    """One pre-flight redaction: original, redacted, spans, tokens."""

    def __init__(self, original, redacted, spans, tokens, latency_ms):
        self.original = original
        self.redacted = redacted
        self.spans = spans          # Span list, original coordinates
        self.tokens = tokens        # list of (token, entity, mode)
        self.latency_ms = latency_ms

    def cloud_payload(self):
        """The only thing that may leave the box: redacted text."""
        return self.redacted


class Unmasking:
    """One post-flight unmasking: restored text, count, latency."""

    def __init__(self, text, restored, restored_count, latency_ms):
        self.text = text
        self.restored = restored
        self.restored_count = restored_count
        self.latency_ms = latency_ms


def _merge_all(rules_spans, secret_spans):
    """Merge secret spans and PII spans. Secrets win on ties,
    longest match wins otherwise."""
    tagged = [(s, 0) for s in secret_spans] + [(s, 1) for s in rules_spans]
    tagged.sort(key=lambda pair: (-(pair[0].end - pair[0].start),
                                  pair[1], pair[0].start))
    kept = []
    for span, _priority in tagged:
        if any(not (span.end <= k.start or span.start >= k.end)
               for k in kept):
            continue
        kept.append(span)
    kept.sort(key=lambda s: s.start)
    return kept


class PreFlightProxy:
    """Redact before the call leaves the box."""

    def __init__(self, vault, audit, fpe=None, fpe_entities=frozenset(),
                 model=DEFAULT_MODEL, base_url=DEFAULT_BASE_URL):
        self.vault = vault
        self.audit = audit
        self.fpe = fpe
        self.fpe_entities = frozenset(fpe_entities)
        self.model = model
        self.base_url = base_url

    def redact(self, text, use_model=False, timeout=120):
        """Redact one text. Returns a Redaction.

        use_model=True runs the SLM leg; when the model is
        unreachable a ModelLegError is raised (the caller decides
        whether to fall back to rules-only, never silently).
        """
        started = time.perf_counter()
        spans = _merge_all(find_spans(text), find_secret_spans(text))
        if use_model:
            model_spans = query_model_spans(
                text, model=self.model, base_url=self.base_url,
                timeout=timeout)
            spans = merge_spans(spans, model_spans)
        tokens = []
        out = []
        pos = 0
        for span in spans:
            value = text[span.start:span.end]
            if (self.fpe is not None
                    and span.entity in self.fpe_entities):
                token = self.fpe.encrypt_digits(value)
                self.vault.tokenize_fpe(span.entity, token, value)
                mode = "fpe"
            else:
                token = self.vault.tokenize(span.entity, value)
                mode = "uuid"
            tokens.append((token, span.entity, mode))
            out.append(text[pos:span.start])
            out.append(token)
            pos = span.end
        out.append(text[pos:])
        latency_ms = (time.perf_counter() - started) * 1000.0
        if self.audit is not None:
            self.audit.append(
                "pre-flight", "redact",
                [token for token, _e, _m in tokens],
                counts={"spans": len(spans),
                        "entities": len({e for _t, e, _m in tokens}),
                        "fpe": sum(1 for _t, _e, m in tokens
                                   if m == "fpe"),
                        "model": bool(use_model)},
                latency_ms=latency_ms)
        return Redaction(text, "".join(out), spans, tokens, latency_ms)


class PostFlightProxy:
    """Unmask on the way back."""

    def __init__(self, vault, audit, fpe=None):
        self.vault = vault
        self.audit = audit
        self.fpe = fpe

    def unmask(self, text):
        """Restore every recognised token in the text."""
        started = time.perf_counter()
        restored_count = 0
        out = text
        for match in UUID_RE.finditer(text):
            token = match.group(0)
            value = self.vault.lookup(token)
            if value is not None:
                out = out.replace(token, value)
                restored_count += 1
        if self.fpe is not None:
            for token in self.vault.fpe_tokens():
                if token in out:
                    value = self.vault.lookup(token)
                    if value is not None:
                        out = out.replace(token, value)
                        restored_count += 1
        latency_ms = (time.perf_counter() - started) * 1000.0
        if self.audit is not None:
            self.audit.append(
                "post-flight", "unmask", [],
                counts={"restored": restored_count},
                latency_ms=latency_ms)
        return Unmasking(text, out, restored_count, latency_ms)
