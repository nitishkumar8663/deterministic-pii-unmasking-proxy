"""Deterministic PII patterns for the unmasking proxy.

Reused from the edge-to-cloud PII split,
patterns P01 to P12, verbatim. One pattern is new here:

  - P13 SSN: US Social Security number, dashed or spaced form.
    This project swaps SSNs and credit cards for UUIDs, and the
    P11 set has no SSN case, so the pattern and the holdout cases
    covering it are new.

Every pattern is inspectable: list_patterns() prints the table, and
each Span cites the pattern id that fired. The matched value is
never copied into a log line outside the redaction record itself.
"""
from __future__ import annotations

import re

# --------------------------------------------------------------------------
# Pattern table: id -> (entity type, compiled regex, description)
# --------------------------------------------------------------------------
PATTERNS = [
    ("P01", "EMAIL", re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     "Email address."),
    ("P02", "PHONE_UK", re.compile(
        r"(?<!\d)(?:\+44\s?7\d{3}|\(?07\d{3}\)?)[\s.-]?\d{3}[\s.-]?\d{3}\b"),
     "UK mobile number, +44 or 07 form."),
    ("P03", "PHONE_UK", re.compile(
        r"(?<!\d)0\d{2,4}[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b"),
     "UK landline number (01/02 area codes, spaces allowed)."),
    ("P04", "POSTCODE_UK", re.compile(
        r"\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b"),
     "UK postcode (outward + inward parts)."),
    ("P05", "SORT_CODE", re.compile(
        r"\b\d{2}-\d{2}-\d{2}\b"),
     "UK bank sort code."),
    ("P06", "ACCOUNT_NO", re.compile(
        r"\b\d{8}\b"),
     "8-digit bank account number (checked only next to the word "
     "account, to avoid matching years and counts)."),
    ("P07", "IBAN", re.compile(
        r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
     "International bank account number."),
    ("P08", "CARD_NO", re.compile(
        r"\b(?:\d[ -]?){13,18}\d\b"),
     "Card number, 14-19 digits with optional spaces/dashes "
     "(validated by Luhn before it counts)."),
    ("P09", "NHS_NO", re.compile(
        r"\b\d{3}\s?\d{3}\s?\d{4}\b"),
     "NHS number, 3-3-4 digits."),
    ("P10", "PASSPORT_UK", re.compile(
        r"\b\d{9}\b"),
     "9-digit UK passport number (checked only next to the word "
     "passport)."),
    ("P11", "DOB", re.compile(
        r"\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b"),
     "Date of birth in D/M/Y form (checked only next to birth/DOB "
     "words, to avoid matching ordinary dates)."),
    ("P12", "PERSON", re.compile(
        r"\b(?i:my name is|i am|i'm|this is|called|mr|mrs|ms|miss|dr)\s+"
        r"([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})"),
     "Person name introduced by a title or self-introduction. The "
     "name itself stays case-sensitive: a case-insensitive match would "
     "redact ordinary lowercase words after 'called'."),
    ("P13", "SSN", re.compile(
        r"\b\d{3}[- ]\d{2}[- ]\d{4}\b"),
     "US Social Security number, dashed or spaced form. New in this "
     "project; the P11 set has no SSN case."),
]

# Patterns that need a context word nearby before they count, because the
# bare shape is ambiguous (an 8-digit run could be a reference number).
CONTEXT_REQUIRED = {
    "P06": (re.compile(r"(?i)\baccount\b"), 40),
    "P10": (re.compile(r"(?i)\bpassport\b"), 40),
    "P11": (re.compile(r"(?i)\b(?:born|birth|dob|date of birth)\b"), 40),
}


def list_patterns():
    """Return the pattern table as a list of dicts, in pattern-id order."""
    return [
        {"id": pid, "type": etype, "description": desc}
        for pid, etype, _rx, desc in PATTERNS
    ]


def _luhn_ok(digits):
    """Luhn checksum for card numbers."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


class Span:
    """One redacted span: character offsets, entity type, pattern id."""

    def __init__(self, start, end, entity, pattern_id):
        self.start = start
        self.end = end
        self.entity = entity
        self.pattern_id = pattern_id

    def __repr__(self):
        return (f"Span({self.start}:{self.end} {self.entity} "
                f"via {self.pattern_id})")


def find_spans(text):
    """Run every deterministic pattern over the text.

    Returns a list of non-overlapping Spans, longest match wins on
    overlap, earlier pattern wins on ties. Card numbers must pass Luhn;
    context-gated patterns must have their context word nearby.
    """
    found = []
    for pid, etype, rx, _desc in PATTERNS:
        for m in rx.finditer(text):
            start, end = m.span()
            if pid == "P12":
                # The regex captures the name in group 1; span only that.
                start, end = m.span(1)
            if pid == "P08":
                digits = re.sub(r"\D", "", text[start:end])
                if len(digits) < 14 or not _luhn_ok(digits):
                    continue
            if pid in CONTEXT_REQUIRED:
                ctx_rx, window = CONTEXT_REQUIRED[pid]
                near = text[max(0, start - window):min(len(text), end + window)]
                if not ctx_rx.search(near):
                    continue
            found.append(Span(start, end, etype, pid))
    # Resolve overlaps: longest first, then earliest pattern order.
    order = {pid: i for i, (pid, *_rest) in enumerate(PATTERNS)}
    found.sort(key=lambda s: (-(s.end - s.start), order[s.pattern_id]))
    kept = []
    for span in found:
        if any(not (span.end <= k.start or span.start >= k.end)
               for k in kept):
            continue
        kept.append(span)
    kept.sort(key=lambda s: s.start)
    return kept
