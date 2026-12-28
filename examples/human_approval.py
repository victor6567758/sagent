"""A risky action needs a human. No model needed."""
from _common import Example

from secure_agent.tool_gateway import SessionState

example = Example()
platform = example.offline_platform()
gateway, identity = platform.tool_gateway, example.identity()
session = SessionState("trace-2", "user-1")

example.title("Deploy without a human, then with one")
out = gateway.call(identity, session, "deploy", {"service": "billing"})
print("no human :", out.status, "|", out.reasons)
out = gateway.call(identity, session, "deploy", {"service": "billing"}, approver=example.approve)
print("approved :", out.status, "|", out.output)
print("\nCheck examples/workspace/deploy.log: only the approved call wrote to it.")
gateway.close()
