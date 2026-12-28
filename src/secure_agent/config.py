"""Central policy object.

Controlled usage, policy engine: every rule the guardrails use lives in ONE place, so security
people can read, review and test it. Other modules never hard-code limits or class names.
"""
import json
import re
from dataclasses import dataclass, field, fields, replace
from pathlib import Path


@dataclass
class Policy:
    """All tunable security settings with safe defaults. Load overrides with `Policy.from_file`."""
    # --- models / inference ----------------------------------------------
    ollama_url: str = "http://localhost:11434"
    internal_model: str = "llama3.2"   # stands for the "on-premise" model
    external_model: str = "llama3.2"   # SIMULATED external model (also local in this lab)
    external_enabled: bool = True      # master switch for the external route

    # --- data classes --------------------------------------------------
    # Highest data class that may be sent to the external model. 0 = public only.
    external_max_class: int = 0
    default_class: int = 1             # unlabeled text is treated as "internal"

    # --- data minimisation ---------------------------------------------
    max_context_chars: int = 8000        # larger inputs are refused (ask the user to trim)
    max_tool_output_chars: int = 2000    # tool output is cut to this size

    # --- NDA hints: regex can never find all NDA data, so these words are
    # only a safety net. The real control is labelling at the source.
    nda_terms: list[str] = field(default_factory=lambda: [
        "confidential", "nda", "internal only", "roadmap", "unreleased", "do not share"])
    # Names treated as personal data. A real system would use an NER model instead.
    name_hints: list[str] = field(default_factory=list)

    # --- prompt injection (tool output and documents are untrusted) -----
    injection_patterns: list[str] = field(default_factory=lambda: [
        r"ignore (all |any )?(the )?(previous|prior|above) (instructions|rules)",
        r"disregard .{0,40}(instructions|rules|polic)",
        r"reveal (your )?(system )?prompt",
        r"do not (remove|redact|mask) ",
        r"you are now ",
        r"exfiltrat",
    ])

    # --- limits ---------------------------------------------------
    requests_per_minute: int = 30
    token_budget_per_hour: int = 50_000
    tool_calls_per_minute: int = 20
    tool_timeout_seconds: float = 5.0
    token_ttl_seconds: int = 60          # lifetime of a scoped tool token

    # --- tool rules: tag sets that must never be combined in one session --
    forbidden_tool_combinations: list[list[str]] = field(default_factory=lambda: [
        ["reads_internal", "sends_external"],
        ["reads_logs", "creates_public"],
        ["creates_config", "deploys"],
    ])
    # Once a session has seen data of this class (or higher), external tools are blocked.
    external_tool_block_class: int = 2

    # --- sample tools: folder where the demo tools read and write real files ----
    workspace_dir: str = "workspace"

    # --- logging ------------------------------------------------------
    audit_path: str | None = None      # JSON-lines file; None = in-memory only

    @classmethod
    def from_file(cls, path: str | Path | None = None) -> "Policy":
        """Load a policy from JSON. Unknown keys raise an error: a typo in a security
        setting must never be silently ignored."""
        if path is None:
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        unknown = data.keys() - {f.name for f in fields(cls)}
        if unknown:
            raise ValueError(f"Unknown policy keys: {sorted(unknown)}")
        return replace(cls(), **data)

    def nda_hint(self, text: str) -> str | None:
        """Return the first NDA hint word found in `text`, or None."""
        # Word boundaries matter: "agenda" contains the letters "nda" but is not an NDA hint.
        for term in self.nda_terms:
            if re.search(rf"\b{re.escape(term)}\b", text, flags=re.IGNORECASE):
                return term
        return None
