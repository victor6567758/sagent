"""Data classes D0-D4 and labels attached at the source.

Not all data is equal. Each class has a rule about which model may see it.
NDA rules are best enforced AT THE SOURCE. The owner of a wiki page, ticket,
repository or table labels it, instead of us guessing from the text.
"""
from dataclasses import dataclass, field
from enum import IntEnum

from .config import Policy
from .detectors import Detector, Finding


class DataClass(IntEnum):
    """Sensitivity levels. A higher number means stricter handling (IntEnum so they can be compared)."""
    D0_PUBLIC = 0         # open docs, open-source code -> may go to external models
    D1_INTERNAL = 1       # internal guides without sensitive content
    D2_CONFIDENTIAL = 2   # NDA content, plans, architecture -> internal model only
    D3_REGULATED = 3      # personal data, finance -> internal only, masked, audited
    D4_SECRET = 4         # keys, tokens, passwords -> must NEVER reach any model


@dataclass
class ResourceLabels:
    """Attributes the data owner sets on a resource."""
    ai_allowed: bool = True                # may this be loaded into an agent at all?
    external_ai_allowed: bool = False      # may this go to an external model?
    contains_pii: bool | None = None       # None = unknown
    contains_secrets: bool | None = None   # None = unknown
    data_class: DataClass | None = None
    owner: str = ""                        # who answers questions about this data
    cache_allowed: bool = False            # may a model provider cache this text?


@dataclass
class Resource:
    """A piece of text plus its source labels, for example a retrieved document."""
    text: str
    labels: ResourceLabels = field(default_factory=ResourceLabels)


@dataclass
class Classification:
    """Result of `Classification.of`: the data class, why it was chosen and what was detected."""
    data_class: DataClass          # highest class found, including secrets (D4)
    effective_class: DataClass     # class AFTER secrets are removed: this is what routing uses
    findings: list[Finding]        # every secret / personal value found in the text
    reasons: list[str]             # human-readable explanation, safe to log

    @classmethod
    def of(cls, text: str, policy: Policy, labels: ResourceLabels | None = None,
           detector: Detector | None = None) -> "Classification":
        """Assign a data class from source labels, detectors and NDA hint words. The highest wins."""
        findings = (detector or Detector.from_policy(policy)).find(text)
        reasons: list[str] = []
        effective = DataClass(policy.default_class)
        highest = effective

        # The source label wins over guessing from the text.
        if labels and labels.data_class is not None:
            effective = highest = labels.data_class
            reasons.append(f"source label says {labels.data_class.name}")
        if labels and labels.contains_pii:
            effective = highest = max(effective, DataClass.D3_REGULATED)
            reasons.append("source label: contains_pii")

        # Detected personal or financial data makes the text regulated (D3).
        if any(f.category in ("pii", "financial") for f in findings):
            effective = highest = max(effective, DataClass.D3_REGULATED)
            reasons.append("personal/financial data detected")

        # NDA status cannot be proven by regex; hint words only raise the class.
        term = policy.nda_hint(text)
        if term:
            effective = highest = max(effective, DataClass.D2_CONFIDENTIAL)
            reasons.append(f"NDA hint word: '{term}'")

        # D4: secrets are removed, never classified "for later". The routing class
        # (effective) is unchanged because the secret will not be sent anywhere.
        if any(f.category == "secret" for f in findings) or (labels and labels.contains_secrets):
            highest = DataClass.D4_SECRET
            reasons.append("secret detected (will be removed, never sent to a model)")

        return cls(highest, effective, findings, reasons)
