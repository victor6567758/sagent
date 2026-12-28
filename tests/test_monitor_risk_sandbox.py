"""Sandbox, monitoring and kill switch, risk classes and the launch checklist."""
import pytest

from secure_agent.monitor import KillSwitch, Monitor
from secure_agent.risk import AgentManifest, RiskClass
from secure_agent.sandbox import Sandbox


# ---------------------------------------------------------------------- monitoring
def test_threshold_raises_an_alert():
    monitor = Monitor(KillSwitch(), rules={"guardrail_block": (3, "alert_only")})
    results = [monitor.record("guardrail_block", "a1") for _ in range(3)]
    assert results[0] is None
    assert results[2].signal == "guardrail_block"


def test_old_events_leave_the_window(clock):
    monitor = Monitor(KillSwitch(), window_seconds=10, rules={"x": (3, "alert_only")}, clock=clock)
    monitor.record("x", "a")
    monitor.record("x", "a")
    clock.now += 100
    assert monitor.record("x", "a") is None


def test_token_spike_disables_the_agent():
    switch = KillSwitch()
    Monitor(switch).record("tokens", "a1", 25_000)
    assert not switch.agent_enabled("a1")


def test_burst_of_writes_makes_the_agent_read_only():
    switch = KillSwitch()
    monitor = Monitor(switch)
    for _ in range(10):
        monitor.record("write_action", "a1")
    assert not switch.writes_allowed("a1")
    assert switch.agent_enabled("a1")            # still alive, just read-only


def test_automatic_response_can_be_turned_off():
    switch = KillSwitch()
    Monitor(switch, auto_response=False).record("tokens", "a1", 99_999)
    assert switch.agent_enabled("a1")


def test_kill_switch_status_and_reset():
    switch = KillSwitch()
    switch.disable_agent("a1")
    switch.disable_external_inference()
    assert switch.status()["agents_off"] == ["a1"]
    switch.reset()
    assert switch.agent_enabled("a1") and switch.external_allowed()


# ------------------------------------------------------------------ risk and checklist
def manifest(**overrides) -> AgentManifest:
    values = dict(purpose="triage", owner="team-a", risk_class=RiskClass.R1_ASSISTANT,
                  identity_id="agent-triage", data_classes_used=[1], models_used=["internal"],
                  tools_used=["search_docs"], scoped_tokens=True, uses_gateway=True,
                  guardrails_enabled=["input", "output"], audit_enabled=True, monitoring_enabled=True,
                  kill_switch_documented=True, has_security_tests=True, review_process=True)
    return AgentManifest(**{**values, **overrides})


def test_complete_manifest_is_ready(registry):
    assert manifest().validate(registry).ready


@pytest.mark.parametrize("overrides", [
    {"identity_id": "team-a"},                                  # reuses the owner's account
    {"logs_raw_prompts": True},                                 # raw prompts in logs
    {"data_classes_used": [2], "models_used": ["external"]},    # confidential data to an external model
    {"scoped_tokens": False},
    {"has_security_tests": False},
])
def test_manifest_problems_make_the_agent_not_ready(overrides):
    assert not manifest(**overrides).validate().ready


def test_unregistered_tool_makes_the_agent_not_ready(registry):
    assert not manifest(tools_used=["random_mcp"]).validate(registry).ready


def test_r3_needs_isolation_and_red_teaming():
    m = manifest(risk_class=RiskClass.R3_CRITICAL, sandbox=True, approval_points=["deploy"])
    assert not m.validate().ready
    m.isolated = m.red_team_planned = True
    assert m.validate().ready


# ---------------------------------------------------------------------------- sandbox
def test_safe_code_runs():
    result = Sandbox().run("print(sum(range(10)))")
    assert result.ok and result.stdout.strip() == "45"


@pytest.mark.parametrize("code", ["import os", "import subprocess", "from socket import socket",
                                  "open('/etc/passwd').read()", "eval('1+1')"])
def test_dangerous_code_is_rejected_before_it_runs(code):
    sandbox = Sandbox()
    assert sandbox.check(code)
    assert not sandbox.run(code).ok


def test_violation_is_reported_to_the_monitor():
    monitor = Monitor(KillSwitch())
    Sandbox(monitor=monitor).run("import socket", agent_id="a1")
    assert any(alert.signal == "sandbox_violation" for alert in monitor.alerts)


def test_endless_loop_hits_the_timeout():
    result = Sandbox(timeout=1).run("while True: pass")
    assert result.timed_out or not result.ok
