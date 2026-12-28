"""Optional: talks to YOUR real Ollama. Skipped automatically when it is not available.

Run it with `ollama serve` up and the model pulled (`ollama pull llama3.2`).
"""
import pytest

from secure_agent import AgentIdentity, Platform, Policy, RiskClass, SecureAgent
from secure_agent.llm import OllamaProvider
from secure_agent.workspace_tools import WorkspaceTools

MODEL = "llama3.2"

pytestmark = pytest.mark.skipif(not OllamaProvider(MODEL).is_available(),
                                reason=f"local Ollama with model '{MODEL}' is not available")


def test_real_model_answers():
    reply = OllamaProvider(MODEL).generate([{"role": "user", "content": "Reply with one word: pong"}])
    assert reply.content.strip()


def test_real_agent_run_through_all_guardrails(workspace):
    platform = Platform.build(Policy(internal_model=MODEL, external_model=MODEL, workspace_dir=str(workspace.root)),
                              registry=WorkspaceTools.build_registry(workspace))
    identity = AgentIdentity("live-agent", "team-a", RiskClass.R2_OPERATIONAL, frozenset({"read_logs"}))
    agent = SecureAgent(identity, "user-1", platform.gateway, platform.tool_gateway, platform.registry)
    run = agent.run("Use the read_logs tool for the billing service and explain in one sentence why payments fail.")
    assert run.status == "ok"
    assert run.answer.strip()
    platform.tool_gateway.close()
