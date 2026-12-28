"""Data minimisation helpers.

First quality gate: do NOT send the full ticket, the whole thread, all logs and
every attachment "because the model will figure it out". Send only what the task needs:
the error text, a stack trace without tokens, the relevant log lines, anonymised IDs.
"""
from collections.abc import Iterable, Mapping
from typing import Any


class Minimizer:
    """Data minimisation settings plus the helpers that apply them."""

    def __init__(self, max_chars: int = 4000, keywords: Iterable[str] = (), max_lines: int = 20,
                 allowed_fields: Iterable[str] = (), dropped_keys: Iterable[str] = ("attachments", "files")) -> None:
        self.max_chars = max_chars
        self.keywords = tuple(k.lower() for k in keywords)
        self.max_lines = max_lines
        self.allowed_fields = frozenset(allowed_fields)
        self.dropped_keys = frozenset(dropped_keys)

    def select_fields(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """Allowlist-based field selection: everything not allowed is dropped."""
        return {key: value for key, value in record.items() if key in self.allowed_fields}

    def keep_relevant_lines(self, text: str) -> str:
        """Keep only log lines that mention a keyword (for example 'ERROR')."""
        lines = [ln for ln in text.splitlines() if any(k in ln.lower() for k in self.keywords)]
        return "\n".join(lines[:self.max_lines])

    def truncate(self, text: str) -> str:
        """Hard cap on context size."""
        return text if len(text) <= self.max_chars else text[:self.max_chars] + " ...[TRUNCATED]"

    def drop_attachments(self, message: Mapping[str, Any]) -> dict[str, Any]:
        """Never pass attachments or files through without analysis."""
        return {key: value for key, value in message.items() if key not in self.dropped_keys}
