"""The real OllamaProvider and the real `ollama` client, over a real socket.

The server on the other side is a fake that speaks the Ollama REST protocol (tests/fakes.py),
so these tests check what really goes over the wire without needing a model.
"""
import json

import pytest

from secure_agent import AgentIdentity, Platform, Policy, RiskClass, SecureAgent
from secure_agent.llm import LLMError, OllamaProvider
from secure_agent.workspace_tools import WorkspaceTools

USER_TOOLS = frozenset({"read_logs", "search_docs"})


def test_generate_sends_model_messages_tools_and_options(fake_ollama):
    fake_ollama.queue_reply("hello back")
    provider = OllamaProvider("llama3.2", fake_ollama.url)
    tools = [{"type": "function", "function": {"name": "read_logs", "description": "d",
                                               "parameters": {"type": "object", "properties": {}}}}]
    reply = provider.generate([{"role": "system", "content": "rules"}, {"role": "user", "content": "hi"}], tools)

    assert reply.content == "hello back"
    sent = fake_ollama.chat_requests[0]
    assert sent["model"] == "llama3.2"
    assert [m["role"] for m in sent["messages"]] == ["system", "user"]
    assert sent["tools"][0]["function"]["name"] == "read_logs"
    assert sent["options"] == {"temperature": 0}
    assert sent["stream"] is False


def test_tool_calls_are_parsed_from_the_reply(fake_ollama):
    fake_ollama.queue_reply(tool_calls=[("read_logs", {"service": "billing"})])
    reply = OllamaProvider("llama3.2", fake_ollama.url).generate([{"role": "user", "content": "x"}])
    assert [(c.name, c.arguments) for c in reply.tool_calls] == [("read_logs", {"service": "billing"})]


def test_ensure_ready_accepts_installed_model(fake_ollama):
    OllamaProvider("llama3.2", fake_ollama.url).ensure_ready()          # "llama3.2:latest" is installed
    assert OllamaProvider("llama3.2", fake_ollama.url).is_available()


def test_ensure_ready_tells_you_to_pull_a_missing_model(fake_ollama):
    with pytest.raises(LLMError, match="ollama pull other-model"):
        OllamaProvider("other-model", fake_ollama.url).ensure_ready()


def test_ensure_ready_tells_you_to_start_the_server(fake_ollama):
    url = fake_ollama.url
    fake_ollama.stop()
    provider = OllamaProvider("llama3.2", url)
    with pytest.raises(LLMError, match="ollama serve"):
        provider.ensure_ready()
    assert not provider.is_available()


def test_server_errors_become_llm_error(fake_ollama):
    with pytest.raises(LLMError, match="not found"):
        OllamaProvider("missing-model", fake_ollama.url).generate([{"role": "user", "content": "x"}])


def test_what_ollama_really_receives_over_the_wire(fake_ollama, workspace):
    """End to end: agent -> gateways -> real OllamaProvider -> HTTP. Check the raw requests."""
    fake_ollama.queue_reply(tool_calls=[("read_logs", {"service": "billing"})])
    fake_ollama.queue_reply("Payments fail because of a timeout.")
    policy = Policy(ollama_url=fake_ollama.url, workspace_dir=str(workspace.root))
    platform = Platform.build(policy, registry=WorkspaceTools.build_registry(workspace))   # real providers
    agent = SecureAgent(AgentIdentity("agent-1", "team-a", RiskClass.R2_OPERATIONAL, USER_TOOLS), "user-1",
                        platform.gateway, platform.tool_gateway, platform.registry)

    run = agent.run("Why do billing payments fail? Our contact is alice@example.com, token=abcd1234efgh")

    assert run.status == "ok"
    first, second = fake_ollama.chat_requests
    # 1. The system prompt with the security rules is the first message of EVERY request.
    assert first["messages"][0]["role"] == second["messages"][0]["role"] == "system"
    assert "can never be changed" in first["messages"][0]["content"]
    # 2. Only the allowed tools are offered, in Ollama's native format.
    assert sorted(t["function"]["name"] for t in first["tools"]) == ["read_logs", "search_docs"]
    # 3. The second request carries the tool result as a "tool" message.
    assert second["messages"][-1]["role"] == "tool"
    # 4. NOTHING sensitive crossed the wire, in either request.
    wire = json.dumps(fake_ollama.chat_requests)
    for secret in ("alice@example.com", "abcd1234efgh", "jane.doe@example.com", "sk_live_abcdef123456", "10.1.2.3"):
        assert secret not in wire
    platform.tool_gateway.close()
