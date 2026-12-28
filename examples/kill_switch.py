"""Emergency stop. No model needed."""
import json

from _common import Example

example = Example()
platform, identity = example.offline_platform(), example.identity("example-agent")

example.title("A signal raises an alert, then the agent is switched off")
platform.monitor.record("pii_external_attempt", identity.agent_id)
print("alerts     :", [(a.signal, a.action) for a in platform.monitor.alerts])
print("kill switch:", json.dumps(platform.killswitch.status()))
platform.killswitch.disable_agent(identity.agent_id)
after = platform.gateway.complete(identity, "user-1", [{"role": "user", "content": "hi"}])
print("next request ->", after.status, "(it never reached a model)")
