"""Sanitisation: four methods, reversible and irreversible modes.

Sanitisation is not just masking with asterisks:
  removal            secret          -> [REMOVED_SECRET]
  masking            +1 555 123 4567 -> +* *** *** **67   (format kept, value hidden)
  pseudonymisation   a@x.io          -> [EMAIL_1]          (stable placeholder)
  generalisation     salary 350000   -> salary [SENSITIVE_FINANCIAL_VALUE]
The right method depends on what the model has to do with the text.
"""
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field

from .detectors import Finding

DEFAULT_STRATEGY = {
    "private_key": "remove", "aws_key": "remove", "jwt": "remove", "bearer": "remove",
    "kv_secret": "remove",
    "email": "pseudonymize", "person": "pseudonymize", "ipv4": "pseudonymize",
    "phone": "mask", "card": "mask",
    "salary": "generalize",
}
# How many trailing digits stay visible when a value of this kind is masked.
DEFAULT_KEEP_LAST = {"card": 4, "phone": 2}
_LABELS = {"email": "EMAIL", "person": "PERSON", "ipv4": "IP"}


class Vault:
    """Placeholder <-> real value mapping.

    Reversible vs irreversible:
      * keep_values=True  -> reversible. The mapping stays in memory INSIDE the trusted
        perimeter, so the user gets a correct final answer ("[PERSON_1] met [PERSON_2]"
        becomes "Ivan met Maria"). Use for internal models.
      * keep_values=False -> irreversible. The same value still gets the same placeholder,
        but the real value is not stored anywhere. Use for external models and low trust.

    This mapping is the most sensitive object in the pipeline. It is never logged.
    """

    def __init__(self, keep_values: bool = True) -> None:
        self.keep_values = keep_values
        self._placeholder_by_value: dict[tuple[str, str], str] = {}
        self._value_by_placeholder: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def __len__(self) -> int:
        return len(self._placeholder_by_value)

    def placeholder(self, kind: str, value: str) -> str:
        """Return a stable placeholder such as [EMAIL_1]: the same value always maps to the same one."""
        # Key on a hash so irreversible mode never needs to keep the real value.
        key = (kind, hashlib.sha256(value.encode()).hexdigest())
        if key not in self._placeholder_by_value:
            label = _LABELS.get(kind, kind.upper())
            self._counters[label] = self._counters.get(label, 0) + 1
            placeholder = f"[{label}_{self._counters[label]}]"
            self._placeholder_by_value[key] = placeholder
            if self.keep_values:
                self._value_by_placeholder[placeholder] = value
        return self._placeholder_by_value[key]

    def restore(self, text: str) -> str:
        """Put real values back (only ever inside the trusted perimeter)."""
        for placeholder, value in self._value_by_placeholder.items():
            text = text.replace(placeholder, value)
        return text


@dataclass
class SanitizeResult:
    """Cleaned text and how many values of each kind were changed."""
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        """Number of values changed."""
        return sum(self.counts.values())


class Sanitizer:
    """Replaces detected values using a strategy per kind: remove, mask, pseudonymize or generalize."""

    def __init__(self, vault: Vault | None = None, reversible: bool = True,
                 strategies: dict[str, str] | None = None, keep_last: dict[str, int] | None = None) -> None:
        # Irreversible mode never stores real values, even if a vault was passed in.
        if not reversible:
            self.vault = Vault(keep_values=False)
        else:
            # `is None`, not `or`: an EMPTY vault is falsy because Vault defines __len__.
            self.vault = vault if vault is not None else Vault()
        self.strategies = {**DEFAULT_STRATEGY, **(strategies or {})}
        self.keep_last = {**DEFAULT_KEEP_LAST, **(keep_last or {})}

    def sanitize(self, text: str, findings: Sequence[Finding]) -> SanitizeResult:
        """Return `text` with every finding replaced. Unknown kinds default to removal (fail safe)."""
        counts: dict[str, int] = {}
        # Replace from right to left so earlier offsets stay valid.
        for f in sorted(findings, key=lambda x: x.start, reverse=True):
            text = text[:f.start] + self._replacement(f) + text[f.end:]
            counts[f.kind] = counts.get(f.kind, 0) + 1
        return SanitizeResult(text, counts)

    def mask_digits(self, value: str, kind: str) -> str:
        """Replace every digit with '*' except the last digits kept for this kind; keep separators."""
        keep_last = self.keep_last.get(kind, 2)
        total = sum(c.isdigit() for c in value)
        seen = 0
        out = []
        for c in value:
            if c.isdigit():
                seen += 1
                out.append(c if seen > total - keep_last else "*")
            else:
                out.append(c)
        return "".join(out)

    def _replacement(self, finding: Finding) -> str:
        """Choose the replacement text for one finding."""
        method = self.strategies.get(finding.kind, "remove")
        if method == "remove":
            return "[REMOVED_SECRET]" if finding.category == "secret" else f"[REMOVED_{finding.kind.upper()}]"
        if method == "mask":
            return self.mask_digits(finding.value, finding.kind)
        if method == "generalize":
            return "[SENSITIVE_FINANCIAL_VALUE]"
        return self.vault.placeholder(finding.kind, finding.value)   # pseudonymize
