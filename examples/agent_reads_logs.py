"""The agent reads logs. NEEDS Ollama (see chapter 8)."""
from _common import Example

from secure_agent import SecureAgent

example = Example()
platform = example.live_platform()
agent = SecureAgent(example.identity(), "user-1", platform.gateway, platform.tool_gateway, platform.registry)

example.title("Look at the SECOND request: the tool result holds placeholders, not raw values")
run = agent.run("Use the read_logs tool for the billing service and explain in one sentence why payments fail.",
                approver=example.approve)
print("\nstatus:", run.status)
print("answer:", run.answer)
platform.tool_gateway.close()
