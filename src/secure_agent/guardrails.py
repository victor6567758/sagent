"""Input and output guardrails.

A guardrail decision is NOT just block or allow. There are six outcomes.
The final decision is made by this deterministic policy layer, never by the LLM.
"""
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from .classification import Classification, DataClass, ResourceLabels
from .config import Policy
from .detectors import Detector
from .sanitizer import Sanitizer, Vault


class Action(str, Enum):
    """The six possible outcomes of a guardrail check (not just allow or block)."""
    ALLOW = "allow"                            # safe, continue
    MASK_AND_ALLOW = "mask_and_allow"          # PII or secrets found -> clean, then continue
    ROUTE_INTERNAL = "route_internal"          # sensitive but legitimate -> internal model only
    ASK_REDUCE_CONTEXT = "ask_reduce_context"  # too much data -> ask the user to cut it
    HUMAN_REVIEW = "human_review"              # unclear or risky -> a person decides
    BLOCK = "block"                            # forbidden source, private key, attack


@dataclass
class GuardrailDecision:
    """The result of an input check: what to do, the data class, the route and the cleaned text."""
    action: Action
    data_class: DataClass
    route: str | None                  # "internal" | "external" | None when the request is stopped
    reasons: list[str] = field(default_factory=list)
    sanitized_text: str = ""           # the only text that may be sent on to a model
    counts: dict[str, int] = field(default_factory=dict)   # kind -> number of values cleaned

    @property
    def stopped(self) -> bool:
        """True when the request must not reach the model."""
        return self.action in (Action.BLOCK, Action.HUMAN_REVIEW, Action.ASK_REDUCE_CONTEXT)


class InputGuardrail:
    """Runs BEFORE any text reaches a model."""

    def __init__(self, policy: Policy, external_allowed: Callable[[], bool] = lambda: True,
                 detector: Detector | None = None) -> None:
        self.policy = policy
        self.detector = detector or Detector.from_policy(policy)
        # The kill switch can turn external inference off at any moment.
        self.external_allowed = external_allowed

    def evaluate(self, text: str, vault: Vault, labels: ResourceLabels | None = None,
                 source: str = "user") -> GuardrailDecision:
        """`source` is "user", "resource" (retrieved document) or "tool" (tool output)."""
        policy = self.policy

        # Step 1: the data owner said "not for AI" -> stop, whatever the text says.
        if labels is not None and not labels.ai_allowed:
            return GuardrailDecision(Action.BLOCK, DataClass.D3_REGULATED, None,
                                     ["source label ai_allowed=false"])

        # Step 2: oversized context is refused; the user must trim it.
        if len(text) > policy.max_context_chars:
            return GuardrailDecision(Action.ASK_REDUCE_CONTEXT, DataClass.D1_INTERNAL, None,
                                     [f"context is {len(text)} chars (limit {policy.max_context_chars})"])

        # Step 3: prompt injection. Untrusted sources (documents, tool output) that
        # try to give orders are blocked; a user message that looks like an attack goes to a human.
        if matches := self.detector.prompt_injection(text):
            action = Action.BLOCK if source in ("tool", "resource") else Action.HUMAN_REVIEW
            return GuardrailDecision(action, DataClass.D1_INTERNAL, None,
                                     [f"possible prompt injection ({len(matches)} pattern(s))"])

        # Step 4: classify (D0-D4) using labels, detectors and NDA hints.
        classification = Classification.of(text, policy, labels, self.detector)

        # A private key is never "incidental": block instead of cleaning.
        if any(f.kind == "private_key" for f in classification.findings):
            return GuardrailDecision(Action.BLOCK, DataClass.D4_SECRET, None, ["private key in input"])

        # Step 5: routing. External only if ALL of these hold: the class is low
        # enough, the data owner allows it, and the kill switch allows it.
        route = "internal"
        if (classification.effective_class <= policy.external_max_class
                and policy.external_enabled
                and self.external_allowed()
                and (labels is None or labels.external_ai_allowed)):
            route = "external"

        # Step 6: transform. Secrets are always removed irreversibly. Other
        # values are pseudonymised reversibly only for the internal model.
        sanitizer = Sanitizer(vault, reversible=(route == "internal"))
        result = sanitizer.sanitize(text, classification.findings)

        # Step 7: pick the outcome.
        if route == "internal" and classification.effective_class >= DataClass.D2_CONFIDENTIAL:
            action = Action.ROUTE_INTERNAL
        elif result.total:
            action = Action.MASK_AND_ALLOW
        else:
            action = Action.ALLOW
        return GuardrailDecision(action, classification.data_class, route, classification.reasons,
                                 result.text, result.counts)


# A markdown image or link with a query string that points outside is a classic way to
# smuggle data out of a chat window.
_EXFILTRATION_LINK = re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*\?[^)]*\)")


@dataclass
class OutputCheck:
    """Model answer after output checks, with counts of redactions and explanatory notes."""
    text: str
    redactions: dict[str, int]
    notes: list[str]


class OutputGuardrail:
    """Runs AFTER the model answers.

    It matters when the answer can be seen by people other than the requester, or when the
    model repeats data it should not have had.
    """

    def __init__(self, policy: Policy, detector: Detector | None = None) -> None:
        self.policy = policy
        self.detector = detector or Detector.from_policy(policy)

    def check(self, text: str) -> OutputCheck:
        """Redact sensitive values and remove data-leaking links from a model answer."""
        notes: list[str] = []
        counts: dict[str, int] = {}
        for f in sorted(self.detector.find(text), key=lambda x: x.start, reverse=True):
            text = text[:f.start] + f"[REDACTED_{f.kind.upper()}]" + text[f.end:]
            counts[f.kind] = counts.get(f.kind, 0) + 1
        if counts:
            notes.append("model output contained sensitive values")
        if _EXFILTRATION_LINK.search(text):
            text = _EXFILTRATION_LINK.sub("[REMOVED_SUSPICIOUS_LINK]", text)
            notes.append("suspicious image/link payload removed")
        return OutputCheck(text, counts, notes)
