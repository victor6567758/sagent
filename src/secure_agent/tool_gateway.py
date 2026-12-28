"""Tool gateway: every tool call is a security boundary.

Calling a service API directly is unsafe, and putting controls on each service one
by one does not scale. One gateway checks everything:
  BEFORE  registry, identity, kill switch, arguments, risk class, tool combinations, taint,
          rate limit, human approval, scoped token
  DURING  timeout (real systems add a network allow-list, a sandbox and resource limits)
  AFTER   prompt-injection check, redaction of personal data and secrets, size limit, audit
"""
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field

from .audit import AuditLogger
from .classification import Classification, DataClass
from .config import Policy
from .detectors import Detector
from .identity import AgentIdentity, TokenService
from .limits import SlidingLimiter
from .minimizer import Minimizer
from .monitor import KillSwitch, Monitor
from .risk import RISK_RULES
from .sanitizer import Sanitizer, Vault
from .tools import ToolRegistry


@dataclass
class SessionState:
    """What has happened so far in ONE agent run. Needed for the combination and taint rules."""
    trace_id: str       # ties together every log line of this run
    initiator: str      # the human the agent works for
    vault: Vault = field(default_factory=Vault)    # placeholders for this run only
    tools_used: list[str] = field(default_factory=list)
    tags_seen: set[str] = field(default_factory=set)   # risk tags of tools already called
    # Taint tracking: the highest data class this session has touched so far.
    max_class: DataClass = DataClass.D0_PUBLIC


@dataclass
class ToolResult:
    """What the tool gateway returns to the agent: a status, cleaned output and denial reasons."""
    status: str          # ok | denied | needs_approval | timeout | error
    output: str = ""
    reasons: list[str] = field(default_factory=list)


# An approver receives the PLAN of a critical action and returns True (go) or False (stop).
Approver = Callable[[dict], bool]


class ToolGateway:
    """The only way an agent can run a tool. Every call passes the checks listed in the module docstring."""

    def __init__(self, registry: ToolRegistry, tokens: TokenService, policy: Policy,
                 audit: AuditLogger, killswitch: KillSwitch, monitor: Monitor,
                 clock: Callable[[], float] = time.time, detector: Detector | None = None,
                 minimizer: Minimizer | None = None) -> None:
        self.registry = registry
        self.tokens = tokens
        self.policy = policy
        self.audit = audit
        self.killswitch = killswitch
        self.monitor = monitor
        self.limiter = SlidingLimiter(policy.tool_calls_per_minute, 60, clock)
        self.detector = detector or Detector.from_policy(policy)
        self.minimizer = minimizer or Minimizer(max_chars=policy.max_tool_output_chars)
        # A threaded timeout cannot kill a running function. Real systems run tools in
        # separate processes or containers so a stuck tool can really be stopped.
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="tool")

    def close(self) -> None:
        """Stop the worker threads."""
        self._pool.shutdown(wait=False, cancel_futures=True)

    # ---------------------------------------------------------------- helpers

    def call(self, identity: AgentIdentity, session: SessionState, tool_name: str,
             args: dict, approver: Approver | None = None) -> ToolResult:
        """Run one tool request if every check passes; otherwise return a denial with reasons.

        Cheap, fail-closed checks run first; the tool itself runs only at the end.
        """
        agent_id = identity.agent_id
        spec = self.registry.get(tool_name)

        # ======================= BEFORE the call =======================
        # 1. A tool outside the trusted registry is never executed.
        if spec is None:
            return self._deny(identity, session, tool_name,
                              ["tool is not in the trusted registry"], signal="unknown_tool")

        # 2. Emergency switches.
        if not self.killswitch.platform_up() or not self.killswitch.agent_enabled(agent_id):
            return self._deny(identity, session, tool_name, ["kill switch: agent or platform disabled"])
        if not self.killswitch.tool_enabled(tool_name):
            return self._deny(identity, session, tool_name, ["kill switch: tool disabled"])
        if spec.kind != "read" and not self.killswitch.writes_allowed(agent_id):
            return self._deny(identity, session, tool_name,
                              ["kill switch: write actions blocked or read-only mode"])

        # 3. Least privilege. The identity lists exactly the tools it may use.
        if tool_name not in identity.allowed_tools:
            return self._deny(identity, session, tool_name, ["tool not allowed for this agent identity"])

        # 4. Validate arguments. Missing, wrongly typed or unexpected keys are refused.
        wrong = [k for k, t in spec.params.items() if not isinstance(args.get(k), t)]
        unexpected = [k for k in args if k not in spec.params and k != "dry_run"]
        if wrong or unexpected:
            return self._deny(identity, session, tool_name,
                              [f"invalid arguments: missing or wrong {wrong}, unexpected {unexpected}"])

        # 5. The risk class decides which kinds of action are allowed at all.
        rules = RISK_RULES[identity.risk_class]
        is_draft = "draft" in spec.tags
        if spec.kind != "read" and not (rules.allow_writes or (rules.allow_drafts and is_draft)):
            return self._deny(identity, session, tool_name,
                              [f"risk class {identity.risk_class.value} does not allow this write action"])

        # 6. Tools that are safe alone can be dangerous together.
        tags_after = session.tags_seen | set(spec.tags)
        for combo in self.policy.forbidden_tool_combinations:
            if set(combo) <= tags_after and not set(combo) <= session.tags_seen:
                return self._deny(identity, session, tool_name, [f"forbidden tool combination: {combo}"])

        # 7. Taint tracking: once sensitive data is in the session, no external tools.
        if spec.kind == "external" and session.max_class >= self.policy.external_tool_block_class:
            return self._deny(identity, session, tool_name,
                              [f"session holds {session.max_class.name} data; external tools are blocked"])

        # 8. Rate limits per agent identity.
        if not self.limiter.allow(agent_id):
            return self._deny(identity, session, tool_name, ["tool rate limit exceeded"])

        # 9. Critical writes show a PLAN (dry run) and wait for a human.
        if rules.needs_approval(spec.kind, spec.critical):
            plan = spec.fn(**{**args, "dry_run": True})
            if approver is None or not approver({"tool": tool_name, "args": args, "plan": plan}):
                self.audit.log("tool_needs_approval", trace_id=session.trace_id,
                               agent_id=agent_id, tool=tool_name, approved=False)
                return ToolResult("needs_approval", "", [f"human approval required: {plan}"])
            self.audit.log("tool_approved", trace_id=session.trace_id, agent_id=agent_id, tool=tool_name)

        # 10. A scoped, single-use token for exactly this call. In a real system the
        #     downstream service verifies it; here we verify it right away to show the flow.
        resource = str(next(iter(args.values()), "*"))[:60]
        token = self.tokens.issue(agent_id, session.initiator, tool_name, resource, spec.kind,
                                  ttl=self.policy.token_ttl_seconds)
        ok, reason = self.tokens.verify(token, agent_id, session.initiator, tool_name, resource, spec.kind)
        if not ok:
            return self._deny(identity, session, tool_name, [f"token check failed: {reason}"])

        # ======================= DURING the call ===================================
        call_args = dict(args)
        if spec.kind == "read":
            call_args.pop("dry_run", None)       # read tools have no dry-run mode
        session.tools_used.append(tool_name)
        session.tags_seen |= set(spec.tags)
        if spec.kind != "read":
            self.monitor.record("write_action", agent_id)   # Burst of writes = signal

        # The tool runs in a worker thread so the timeout can stop us waiting for it.
        future = self._pool.submit(spec.fn, **call_args)
        try:
            raw = future.result(timeout=self.policy.tool_timeout_seconds)
        except FutureTimeout:
            future.cancel()
            self.audit.log("tool_timeout", trace_id=session.trace_id, agent_id=agent_id, tool=tool_name)
            return ToolResult("timeout", "", ["tool timed out"])
        except ValueError as exc:
            # Our own argument validation (for example an unsafe file name). Safe to explain.
            self.audit.log("tool_error", trace_id=session.trace_id, agent_id=agent_id,
                           tool=tool_name, error="ValueError")
            return ToolResult("error", "", [f"invalid argument: {exc}"])
        except Exception as exc:   # noqa: BLE001 - a buggy tool must not crash the agent
            self.audit.log("tool_error", trace_id=session.trace_id, agent_id=agent_id,
                           tool=tool_name, error=type(exc).__name__)
            return ToolResult("error", "", [f"tool failed: {type(exc).__name__}"])

        # ======================= AFTER the call ====================================
        raw = str(raw)
        # Tool output is untrusted data. If it tries to give orders, drop it.
        if self.detector.prompt_injection(raw):
            self.monitor.record("guardrail_block", agent_id)
            self.audit.log("tool_output_blocked", trace_id=session.trace_id, agent_id=agent_id,
                           tool=tool_name, reason="prompt injection in tool output")
            return ToolResult("denied", "", ["tool output contained instructions (prompt injection)"])

        # Check point 2: clean what the tool returned BEFORE the model sees it,
        # and remember the highest data class (taint) for the rules above.
        classification = Classification.of(raw, self.policy, detector=self.detector)
        session.max_class = max(session.max_class, classification.effective_class)
        cleaned = Sanitizer(session.vault, reversible=True).sanitize(raw, classification.findings)
        output = self.minimizer.truncate(cleaned.text)    #

        # `args` is a forbidden audit key, so only a fingerprint is stored.
        self.audit.log("tool_call", trace_id=session.trace_id, agent_id=agent_id,
                       user_id=session.initiator, tool=tool_name, kind=spec.kind, outcome="ok",
                       data_class=classification.effective_class.name, redacted=cleaned.total, args=args)
        return ToolResult("ok", output, [])

    def _deny(self, identity: AgentIdentity, session: SessionState, tool: str,
              reasons: list[str], signal: str = "tool_denied") -> ToolResult:
        """Refuse a call: count it as a monitoring signal, audit it and return the reasons."""
        self.monitor.record(signal, identity.agent_id)
        self.audit.log("tool_denied", trace_id=session.trace_id, agent_id=identity.agent_id,
                       user_id=session.initiator, tool=tool, reasons=reasons)
        return ToolResult("denied", "", reasons)
