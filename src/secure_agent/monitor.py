"""Monitoring signals and the kill switch.

You must be able to STOP an agent. Monitoring turns logs into alerts, and some
alerts switch a kill-switch level on automatically.
"""
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass


class KillSwitch:
    """Six levels, from a single agent up to the whole platform."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Switch everything back on (used by tests and demos)."""
        self._agents_off: set[str] = set()
        self._tools_off: set[str] = set()
        self._agents_read_only: set[str] = set()
        self._writes_blocked = False
        self._external_off = False
        self._platform_off = False

    def disable_agent(self, agent_id: str) -> None:
        """Level 1: switch off one agent."""
        self._agents_off.add(agent_id)

    def disable_tool(self, tool: str) -> None:
        """Level 2: switch off one tool for everyone."""
        self._tools_off.add(tool)

    def block_all_writes(self) -> None:
        """Level 3: refuse every write action."""
        self._writes_blocked = True

    def disable_external_inference(self) -> None:
        """Level 4: no request may go to an external model."""
        self._external_off = True

    def set_read_only(self, agent_id: str) -> None:
        """Level 5: one agent may only read."""
        self._agents_read_only.add(agent_id)

    def shutdown_platform(self) -> None:
        """Level 6: stop everything."""
        self._platform_off = True

    def platform_up(self) -> bool:
        """Query methods below: the gateways ask these before every model or tool call."""
        return not self._platform_off

    def agent_enabled(self, agent_id: str) -> bool:
        """True unless this agent was switched off."""
        return agent_id not in self._agents_off

    def tool_enabled(self, tool: str) -> bool:
        """True unless this tool was switched off."""
        return tool not in self._tools_off

    def external_allowed(self) -> bool:
        """True while external inference is not switched off."""
        return not self._external_off

    def writes_allowed(self, agent_id: str) -> bool:
        """True unless writes are blocked globally or this agent is read-only."""
        return not self._writes_blocked and agent_id not in self._agents_read_only

    def status(self) -> dict[str, object]:
        """Snapshot of every switch, for dashboards and audit."""
        return {"agents_off": sorted(self._agents_off), "tools_off": sorted(self._tools_off),
                "read_only_agents": sorted(self._agents_read_only),
                "writes_blocked": self._writes_blocked, "external_off": self._external_off,
                "platform_off": self._platform_off}


@dataclass
class Alert:
    """A signal that crossed its threshold, and the automatic response that was chosen."""
    signal: str
    agent_id: str
    count: float     # total amount seen inside the time window
    action: str


# signal -> (threshold inside the time window, automatic response)
DEFAULT_RULES: dict[str, tuple[float, str]] = {
    "tokens":               (20_000, "disable_agent"),      # sharp rise in token usage
    "external_request":     (50, "disable_external"),       # surge of requests to external models
    "guardrail_block":      (5, "alert_only"),              # surge of guardrail blocks
    "pii_external_attempt": (1, "disable_external"),        # personal data headed outside
    "unknown_tool":         (1, "alert_only"),              # call to a tool outside the registry
    "tool_denied":          (5, "alert_only"),
    "write_action":         (10, "read_only"),              # many write actions in a short time
    "sandbox_violation":    (1, "alert_only"),              # forbidden command or file access
}


class Monitor:
    """Counts security signals per agent in a sliding window and raises alerts at thresholds."""
    def __init__(self, killswitch: KillSwitch | None = None, window_seconds: float = 60.0,
                 rules: dict[str, tuple[float, str]] | None = None,
                 clock: Callable[[], float] = time.time, auto_response: bool = True) -> None:
        self.killswitch = killswitch
        self.window = window_seconds
        self.clock = clock
        self.auto_response = auto_response
        self.rules = rules or DEFAULT_RULES
        self._events: defaultdict[tuple[str, str], deque[tuple[float, float]]] = defaultdict(deque)
        self.alerts: list[Alert] = []

    def record(self, signal: str, agent_id: str, amount: float = 1) -> Alert | None:
        """Add an event; return an Alert (and maybe flip a kill switch) if the threshold is reached."""
        now = self.clock()
        events = self._events[(signal, agent_id)]
        events.append((now, amount))
        while events and events[0][0] < now - self.window:        # sliding window
            events.popleft()
        total = sum(a for _, a in events)
        rule = self.rules.get(signal)
        if rule and total >= rule[0]:
            alert = Alert(signal, agent_id, total, rule[1])
            self.alerts.append(alert)
            self._respond(alert)
            return alert
        return None

    def _respond(self, alert: Alert) -> None:
        """Map an alert to the matching kill-switch level (automatic containment)."""
        if not (self.auto_response and self.killswitch):
            return
        if alert.action == "disable_agent":
            self.killswitch.disable_agent(alert.agent_id)
        elif alert.action == "disable_external":
            self.killswitch.disable_external_inference()
        elif alert.action == "read_only":
            self.killswitch.set_read_only(alert.agent_id)
