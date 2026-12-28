"""Risk classes R0-R3, the agent manifest and the launch checklist.

Deploy an agent like a PRODUCT, not like a prompt. If the manifest cannot be
filled in, the agent is not ready for production.
Requirements depend on risk. A test agent and an agent that touches production
must not get the same rules.
"""
from dataclasses import dataclass, field
from enum import Enum


class RiskClass(Enum):
    """How much damage an agent could do. A higher class gets stricter controls."""
    R0_SANDBOX = "R0"       # test data only, no production access, no writes
    R1_ASSISTANT = "R1"     # reads non-critical data, creates drafts
    R2_OPERATIONAL = "R2"   # internal systems, limited writes with approval
    R3_CRITICAL = "R3"      # production, finance, PII, access management, security


@dataclass(frozen=True)
class RiskRules:
    """Controls that a risk class requires."""
    allow_writes: bool
    allow_drafts: bool
    approval: str            # which writes need a human: "none" | "critical" | "all"
    sandbox_required: bool   # code execution must be sandboxed
    human_in_loop: bool      # a person supervises the agent
    red_team: bool           # regular attack testing is required

    def needs_approval(self, kind: str, critical: bool) -> bool:
        """Not every action needs a human, otherwise the agent is useless."""
        if kind == "read":
            return False
        return self.approval == "all" or (self.approval == "critical" and critical)


RISK_RULES: dict[RiskClass, RiskRules] = {
    RiskClass.R0_SANDBOX:     RiskRules(False, False, "none",     False, False, False),
    RiskClass.R1_ASSISTANT:   RiskRules(False, True,  "none",     False, False, False),
    RiskClass.R2_OPERATIONAL: RiskRules(True,  True,  "critical", True,  False, False),
    RiskClass.R3_CRITICAL:    RiskRules(True,  True,  "all",      True,  True,  True),
}


@dataclass
class ChecklistItem:
    """One line of the launch checklist: what was checked, whether it passed, and a hint."""
    name: str
    ok: bool
    note: str = ""


@dataclass
class Checklist:
    """The result of `AgentManifest.validate`: every checked item and the final verdict."""
    items: list[ChecklistItem]

    def __iter__(self):
        return iter(self.items)

    @property
    def ready(self) -> bool:
        """The agent may launch only when every checklist item passes."""
        return all(item.ok for item in self.items)


@dataclass
class AgentManifest:
    """Everything that must be written down BEFORE launch."""
    purpose: str = ""                              # what the agent is for, in one sentence
    owner: str = ""                                # accountable person or team
    risk_class: RiskClass | None = None
    identity_id: str = ""                          # dedicated identity, not the owner's account
    data_classes_used: list[int] = field(default_factory=list)   # numbers 0-4 (D0-D4)
    models_used: list[str] = field(default_factory=list)       # "internal" / "external"
    tools_used: list[str] = field(default_factory=list)
    scoped_tokens: bool = False                    # uses per-call tokens instead of one broad key
    uses_gateway: bool = False                     # all model and tool access goes through gateways
    approval_points: list[str] = field(default_factory=list)       # actions that wait for a human
    executes_code: bool = False
    sandbox: bool = False                          # generated code runs in a sandbox
    guardrails_enabled: list[str] = field(default_factory=list)    # "input", "output"
    audit_enabled: bool = False
    logs_raw_prompts: bool = False                 # must stay False: raw prompts leak data
    monitoring_enabled: bool = False
    kill_switch_documented: bool = False
    has_security_tests: bool = False
    review_process: bool = False
    isolated: bool = False                         # runs in a separate network / account
    red_team_planned: bool = False

    def validate(self, registry=None) -> "Checklist":
        """The minimum security checklist, plus extras that depend on the risk class."""
        m = self
        rules = RISK_RULES.get(m.risk_class) if m.risk_class else None
        items = [
            ChecklistItem("owner and purpose defined", bool(m.owner and m.purpose)),
            ChecklistItem("risk class assigned", m.risk_class is not None),
            ChecklistItem("dedicated identity", bool(m.identity_id) and m.identity_id != m.owner,
                          "must not reuse the owner's account"),
            ChecklistItem("least privilege (scoped tokens)", m.scoped_tokens),
            ChecklistItem("data in use documented", bool(m.data_classes_used)),
            ChecklistItem("input and output guardrails on", {"input", "output"} <= set(m.guardrails_enabled)),
            ChecklistItem("external inference only via gateway", m.uses_gateway),
            ChecklistItem("audit enabled, raw prompts not logged", m.audit_enabled and not m.logs_raw_prompts),
            ChecklistItem("monitoring and kill switch", m.monitoring_enabled and m.kill_switch_documented),
            ChecklistItem("security regression tests exist", m.has_security_tests),
            ChecklistItem("review process for new tools, data and models", m.review_process),
        ]
        if registry is not None:   # Tools only from the trusted registry
            missing = [tool for tool in m.tools_used if registry.get(tool) is None]
            items.append(ChecklistItem("tools come from the trusted registry", not missing,
                                       f"not registered: {missing}" if missing else ""))
        if m.data_classes_used and max(m.data_classes_used) >= 2 and "external" in m.models_used:
            items.append(ChecklistItem("D2+ data never uses an external model", False))   #
        if m.executes_code or (rules and rules.sandbox_required):
            items.append(ChecklistItem("code runs in a sandbox", m.sandbox))               #
        if rules:
            if rules.approval != "none":
                items.append(ChecklistItem("approval points defined for write actions", bool(m.approval_points)))
            if rules.human_in_loop:
                items.append(ChecklistItem("human-in-the-loop and isolation (R3)", m.isolated))
            if rules.red_team:
                items.append(ChecklistItem("regular red teaming planned (R3)", m.red_team_planned))
        return Checklist(items)
