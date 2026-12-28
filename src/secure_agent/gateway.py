"""AI gateway: the single exit point for model access (the "AI proxy").

The agent must NOT call models directly.
One proxy gives authentication, classification and cleaning, routing,
policies and limits, logging and emergency controls in ONE place.

Request flow:
  kill switch -> rate limit -> input guardrail -> routing -> budget -> model ->
  output guardrail -> restore placeholders -> audit + monitoring
"""
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from .audit import AuditLogger
from .classification import DataClass
from .config import Policy
from .detectors import Detector
from .guardrails import Action, GuardrailDecision, InputGuardrail, OutputGuardrail
from .identity import AgentIdentity
from .limits import SlidingLimiter
from .llm import ChatProvider, LLMError, ToolCall
from .monitor import KillSwitch, Monitor
from .sanitizer import Vault


@dataclass
class GatewayResult:
    """What the AI gateway returns: a status, the (restored) answer and what happened on the way."""
    status: str      # ok | blocked | needs_review | reduce_context | rate_limited | disabled | error
    text: str = ""
    route: str | None = None        # "internal" | "external" | None if the model was not called
    model: str = ""
    trace_id: str = ""
    data_class: DataClass = DataClass.D1_INTERNAL   # most sensitive class among the inputs
    decisions: list[GuardrailDecision] = field(default_factory=list)   # one per input message
    notes: list[str] = field(default_factory=list)
    # Tools the model asked for, with placeholders already put back (these go to the tool gateway).
    tool_calls: list[ToolCall] = field(default_factory=list)
    # The assistant message exactly as the model produced it (placeholders, no real values).
    # This is what goes back into the conversation history, never the restored version.
    assistant_message: dict = field(default_factory=dict)


_STATUS_FOR_STOPPED_ACTION = {
    Action.BLOCK: "blocked",
    Action.HUMAN_REVIEW: "needs_review",
    Action.ASK_REDUCE_CONTEXT: "reduce_context",
}


class AIGateway:
    """Single exit point to models. Applies every guardrail, limit and routing rule before a model is called."""

    def __init__(self, policy: Policy, internal: ChatProvider, external: ChatProvider,
                 audit: AuditLogger, killswitch: KillSwitch, monitor: Monitor,
                 clock: Callable[[], float] = time.time, detector: Detector | None = None) -> None:
        self.policy = policy
        self.providers = {"internal": internal, "external": external}
        self.audit = audit
        self.killswitch = killswitch
        self.monitor = monitor
        self.input_guardrail = InputGuardrail(policy, killswitch.external_allowed, detector)
        self.output_guardrail = OutputGuardrail(policy, detector)
        self.request_limiter = SlidingLimiter(policy.requests_per_minute, 60, clock)
        self.token_limiter = SlidingLimiter(policy.token_budget_per_hour, 3600, clock)

    def complete(self, identity: AgentIdentity, initiator: str, messages: list[dict],
                 vault: Vault | None = None, trace_id: str = "", requested_route: str | None = None,
                 tools: list[dict] | None = None) -> GatewayResult:
        """Send `messages` to a model, but only after every guardrail agrees.

        Messages may carry `labels` (ResourceLabels) and `source` ("user", "resource", "tool").
        `requested_route` shows that the CALLER cannot force a route (see step 4).
        `tools` are the tool descriptions the model may ask for (already filtered by identity).
        """
        trace = trace_id or uuid.uuid4().hex[:12]
        agent_id = identity.agent_id

        def finish(status: str, **kwargs) -> GatewayResult:
            return self._finish(identity, initiator, GatewayResult(status, trace_id=trace, **kwargs))

        # Step 1: emergency controls come first.
        if not self.killswitch.platform_up() or not self.killswitch.agent_enabled(agent_id):
            return finish("disabled", notes=["kill switch active"])

        # Step 2: limits belong to the agent identity, not to the user.
        if not self.request_limiter.allow(agent_id):
            return finish("rate_limited", notes=["too many requests"])

        # Step 3: guardrail on EVERY non-system message.
        vault = vault if vault is not None else Vault()   # an empty Vault is falsy (it has __len__)
        safe_messages: list[dict[str, str]] = []
        decisions: list[GuardrailDecision] = []
        for message in messages:
            if message["role"] == "system":
                safe_messages.append({"role": "system", "content": message["content"]})
                continue
            source = message.get("source") or ("tool" if message["role"] == "tool" else "user")
            decision = self.input_guardrail.evaluate(
                message["content"], vault, message.get("labels"), source)
            decisions.append(decision)
            if decision.stopped:                         # the model is never called
                self.monitor.record("guardrail_block", agent_id)
                return finish(_STATUS_FOR_STOPPED_ACTION[decision.action], decisions=decisions,
                              notes=decision.reasons, data_class=decision.data_class)
            safe = {"role": message["role"], "content": decision.sanitized_text}
            for key in ("tool_calls", "tool_name"):      # pass the tool-call protocol fields through
                if key in message:
                    safe[key] = message[key]
            safe_messages.append(safe)

        # Step 4: routing. The MOST restrictive message decides the route.
        worst_class = max((d.data_class for d in decisions), default=DataClass.D1_INTERNAL)
        route = "internal" if (not decisions or any(d.route == "internal" for d in decisions)) else "external"
        if requested_route == "external" and route == "internal":
            # A caller asked for external, but the data says no: record it.
            self.monitor.record("pii_external_attempt", agent_id)
        if route == "external" and not self.killswitch.external_allowed():
            route = "internal"
        provider = self.providers[route]

        # Step 5: token budget (rough estimate: 4 characters is about 1 token).
        estimated_tokens = sum(len(m["content"]) for m in safe_messages) // 4
        if not self.token_limiter.allow(agent_id, cost=max(1, estimated_tokens)):
            return finish("rate_limited", notes=["token budget exhausted"])
        self.monitor.record("tokens", agent_id, estimated_tokens)
        if route == "external":
            self.monitor.record("external_request", agent_id)

        # Step 6: only now do we call the model.
        try:
            reply = provider.generate(safe_messages, tools=tools)
        except LLMError as exc:
            return finish("error", route=route, model=provider.name, decisions=decisions, notes=[str(exc)])

        # Step 7: output guardrail, THEN restore placeholders.
        # Restoring happens last, inside the trusted perimeter, so the user and the tools see
        # real values but the model and the logs never did.
        checked = self.output_guardrail.check(reply.content)
        model_calls = [ToolCall(c.name, {k: self._clean_argument(v) for k, v in c.arguments.items()})
                       for c in reply.tool_calls]
        restore = vault.restore if route == "internal" else (lambda text: text)
        return finish(
            "ok", text=restore(checked.text), route=route, model=provider.name, data_class=worst_class,
            decisions=decisions, notes=checked.notes,
            tool_calls=[ToolCall(c.name, {k: restore(v) if isinstance(v, str) else v
                                          for k, v in c.arguments.items()}) for c in model_calls],
            assistant_message={"role": "assistant", "content": checked.text,
                               **({"tool_calls": [{"function": {"name": c.name, "arguments": c.arguments}}
                                                  for c in model_calls]} if model_calls else {})})

    def _finish(self, identity: AgentIdentity, initiator: str, result: GatewayResult) -> GatewayResult:
        """Audit only IDs, decisions and counts, never the text itself."""
        self.audit.log(
            "llm_request", trace_id=result.trace_id, agent_id=identity.agent_id, user_id=initiator,
            status=result.status, data_class=result.data_class.name, route=result.route,
            model=result.model, guardrail=[d.action.value for d in result.decisions],
            redacted=sum(sum(d.counts.values()) for d in result.decisions))
        return result

    def _clean_argument(self, value):
        """The output guardrail also covers what the model puts into tool arguments."""
        return self.output_guardrail.check(value).text if isinstance(value, str) else value
