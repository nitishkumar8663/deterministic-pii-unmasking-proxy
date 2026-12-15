"""Model leg for the pre-flight proxy: gemma3:4b via Ollama.

Reused approach from the edge-to-cloud PII split, `piisplit/redactor.py`, with SSN added to the entity list.
The local SLM is asked for PII spans the deterministic rules
missed. It can only add spans, never remove a rules span, and
garbage output contributes nothing.

The model leg is deliberately conservative: spans are accepted
only when they name a known entity type, sit inside the text, and
do not overlap a rules span (rules win on overlap). A model that
hallucinates spans can only add wrong spans, never un-redact a
rules span; wrong spans show up as false positives in the metric.

Spans are text-anchored, not offset-anchored. The model returns
the exact substring plus its type, and the parser locates that
substring in the original text. Measured on this box (see the demo
probe), gemma3:4b names the right entities but reports character
offsets that are wrong, sometimes wildly, so offset items are
accepted only as a fallback and text items are preferred. A
returned substring that does not occur verbatim in the original
text is dropped.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

from .patterns import Span

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "gemma3:4b-it-q8_0"

ENTITY_TYPES = {
    "PERSON", "EMAIL", "PHONE_UK", "POSTCODE_UK", "SORT_CODE",
    "ACCOUNT_NO", "IBAN", "CARD_NO", "NHS_NO", "PASSPORT_UK", "DOB",
    "SSN", "ADDRESS", "NAME",
}


class ModelLegError(RuntimeError):
    pass


def _resolve_text_span(text, value, used):
    """Locate a model-returned substring in the original text.

    Returns (start, end) for the first occurrence that does not
    overlap an already used span, or None when the substring never
    occurs verbatim. Duplicate values resolve to distinct
    occurrences in order.
    """
    if not value:
        return None
    start = 0
    while True:
        found = text.find(value, start)
        if found < 0:
            return None
        end = found + len(value)
        if not any(not (end <= s or found >= e) for s, e in used):
            return (found, end)
        start = found + 1


def parse_model_spans(text, raw):
    """Parse model output into validated Spans.

    Pure function, no network: takes the raw model reply string and
    returns the spans it yields. Two item shapes are accepted:

    - {"text": "<exact substring>", "type": "..."} (preferred,
      text-anchored);
    - {"start": int, "end": int, "type": "..."} (offset fallback).

    Anything malformed, out of range, of unknown type, or (for the
    text shape) not verbatim in the original text is dropped.
    """
    match = re.search(r"\[.*\]", raw, re.DOTALL)
    if not match:
        return []
    try:
        items = json.loads(match.group(0))
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []
    spans = []
    used = []
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            etype = str(item["type"]).upper()
        except (KeyError, TypeError, ValueError):
            continue
        if etype not in ENTITY_TYPES:
            continue
        if "text" in item:
            try:
                value = str(item["text"])
            except (TypeError, ValueError):
                continue
            resolved = _resolve_text_span(text, value, used)
            if resolved is None:
                continue
            start, end = resolved
        else:
            try:
                start, end = int(item["start"]), int(item["end"])
            except (KeyError, TypeError, ValueError):
                continue
            if not (0 <= start < end <= len(text)):
                continue
        spans.append(Span(start, end, etype, "MODEL"))
        used.append((start, end))
    return spans


def _model_prompt(text):
    return (
        "Find personal information in the text below. Return ONLY a JSON "
        "list of objects with keys text and type. text is the exact "
        "substring from the text, copied character for character. type "
        "is one of: PERSON, EMAIL, PHONE_UK, POSTCODE_UK, SORT_CODE, "
        "ACCOUNT_NO, IBAN, CARD_NO, NHS_NO, PASSPORT_UK, DOB, SSN, "
        "ADDRESS. Include names, addresses, and any identifiers. "
        "Report a person's name as its own item even when the same "
        "name also appears inside an email address or username. If "
        "there is no personal information, return [].\n\n"
        "Example 1:\n"
        "Text: Meera Patel called about the order.\n"
        '[{"text": "Meera Patel", "type": "PERSON"}]\n\n'
        "Example 2:\n"
        "Text: My card 4111 1111 1111 1111 expires soon.\n"
        '[{"text": "4111 1111 1111 1111", "type": "CARD_NO"}]\n\n'
        "Text:\n" + text + "\n\nJSON:"
    )


def query_model_spans(text, model=DEFAULT_MODEL,
                      base_url=DEFAULT_BASE_URL, timeout=120):
    """Ask the local SLM for PII spans. Raises ModelLegError when
    Ollama is unreachable or answers badly. The caller decides
    whether to fall back to rules-only, never silently."""
    payload = {
        "model": model, "prompt": _model_prompt(text), "stream": False,
        "options": {"temperature": 0.0},
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/generate", data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise ModelLegError("Ollama unreachable: " + str(exc)) from exc
    except (json.JSONDecodeError, TimeoutError) as exc:
        raise ModelLegError("bad Ollama response: " + str(exc)) from exc
    return parse_model_spans(text, body.get("response", "").strip())


def merge_spans(rules_spans, model_spans):
    """Merge model spans into rules spans. Rules win on overlap."""
    merged = list(rules_spans)
    for span in model_spans:
        if any(not (span.end <= s.start or span.start >= s.end)
               for s in merged):
            continue
        merged.append(span)
    merged.sort(key=lambda s: s.start)
    return merged
