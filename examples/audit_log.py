"""Audit without leaks. No model needed."""
import json

from _common import Example

from secure_agent.sanitizer import Vault
from secure_agent.tool_gateway import SessionState

example = Example()
platform, identity = example.offline_platform(), example.identity()
secret_email = "alice@example.com"
platform.gateway.input_guardrail.evaluate(f"Reply to {secret_email}", Vault())
platform.tool_gateway.call(identity, SessionState("t", "user-1"), "read_logs", {"service": "billing"})

example.title("Audit events: identifiers and decisions only")
for event in platform.audit.events:
    print(json.dumps(event))
print(f"\nThe email {secret_email!r} appears in the log:", secret_email in json.dumps(platform.audit.events))
platform.tool_gateway.close()
