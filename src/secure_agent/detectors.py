"""Deterministic detectors for secrets, personal data and prompt injection.

The model must not be the only DLP: an LLM can miss data, invent labels and be
talked out of redacting by a prompt injection. Regexes and checksums are boring, repeatable
and easy to regression-test, so the final decision is always made by code like this.

Personal data is more than "name, email, phone". Categories covered here:
direct identifiers (email, phone), financial data (cards, salaries), technical identifiers
(IP addresses), secrets (keys, tokens, passwords, private keys) and configurable names.
"""
import re
from collections.abc import Iterable
from dataclasses import dataclass

from .config import Policy


@dataclass(frozen=True)
class Finding:
    """One sensitive value found in a text, with its position."""
    kind: str        # e.g. "email", "card", "bearer"
    category: str    # "secret" | "pii" | "financial"
    start: int       # character offsets into the original text
    end: int
    value: str


# (kind, category, compiled regex). ORDER MATTERS: earlier patterns win on overlap, so
# secrets are matched before generic phone/number patterns. If a regex has a capture group,
# only the group is reported (the token value, not the word "password").
_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("private_key", "secret", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")),
    ("aws_key", "secret", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", "secret", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", "secret", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{8,}=*)")),
    ("kv_secret", "secret", re.compile(
        r"(?i)\b(?:api[_-]?key|token|password|passwd|secret|client_secret)\b\s*[:=]\s*[\"']?([^\s\"',;]{4,})")),
    ("email", "pii", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("card", "financial", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("ipv4", "pii", re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("salary", "financial", re.compile(r"(?i)\b(?:salary|compensation|bonus)\b\D{0,12}(\d[\d,. ]*\d)")),
    ("phone", "pii", re.compile(r"(?<![\w.])\+?\d[\d\s()-]{7,}\d(?![\w.])")),
]


class Detector:
    """Finds secrets, personal data and prompt injection. Configured once, shared by all components."""

    def __init__(self, name_hints: Iterable[str] = (), injection_patterns: Iterable[str] = ()) -> None:
        self.name_hints = tuple(name_hints)
        self.injection_patterns = tuple(injection_patterns)

    @classmethod
    def from_policy(cls, policy: Policy) -> "Detector":
        """Build a detector with the name list and injection patterns of the policy."""
        return cls(policy.name_hints, policy.injection_patterns)

    def find(self, text: str) -> list[Finding]:
        """Return non-overlapping findings sorted by position."""
        candidates: list[Finding] = []
        for kind, category, rx in _PATTERNS:
            for m in rx.finditer(text):
                start, end = m.span(1) if rx.groups else m.span()
                value = text[start:end]
                digits = re.sub(r"\D", "", value)
                if kind == "card" and not (13 <= len(digits) <= 19 and self._luhn_ok(digits)):
                    continue  # long number but wrong checksum: not a card
                if kind == "phone" and not 10 <= len(digits) <= 15:
                    continue  # too short: probably a date or an id, not a phone
                candidates.append(Finding(kind, category, start, end, value))

        for name in self.name_hints:  # stand-in for a real NER model
            for m in re.finditer(r"\b" + re.escape(name) + r"\b", text):
                candidates.append(Finding("person", "pii", m.start(), m.end(), m.group()))

        # Resolve overlaps: keep the first candidate (patterns are ordered by priority).
        accepted: list[Finding] = []
        for f in candidates:
            if all(f.end <= a.start or f.start >= a.end for a in accepted):
                accepted.append(f)
        return sorted(accepted, key=lambda f: f.start)

    def prompt_injection(self, text: str) -> list[str]:
        """Return the injection patterns that match.

        Run this on UNTRUSTED text only (retrieved documents, tool output). Such text
        is data and must never be allowed to give orders to the agent.
        """
        return [p for p in self.injection_patterns if re.search(p, text, flags=re.IGNORECASE)]

    def _luhn_ok(self, digits: str) -> bool:
        """Luhn checksum: separates real card numbers from random long numbers."""
        total, double = 0, False
        for ch in reversed(digits):
            d = int(ch)
            if double:
                d = d * 2 - 9 if d > 4 else d * 2
            total += d
            double = not double
        return total % 10 == 0
