"""Is this agent ready for production? No model needed."""
from _common import Example

from secure_agent import RiskClass
from secure_agent.risk import AgentManifest

example = Example()
platform = example.offline_platform()
manifest = AgentManifest(
    purpose="billing triage", owner="team-a", risk_class=RiskClass.R2_OPERATIONAL,
    identity_id="example-agent", data_classes_used=[1, 3], models_used=["internal"],
    tools_used=["read_logs", "deploy"], scoped_tokens=True, uses_gateway=True,
    approval_points=["deploy"], sandbox=True, guardrails_enabled=["input", "output"],
    audit_enabled=True, monitoring_enabled=True, kill_switch_documented=True,
    has_security_tests=True, review_process=True)

example.title("Launch checklist")
checklist = manifest.validate(platform.registry)
for item in checklist:
    print(f"[{'x' if item.ok else ' '}] {item.name} {item.note}")
print("READY FOR PRODUCTION:", checklist.ready)
print("\nNow change one field above (for example scoped_tokens=False) and run it again.")
