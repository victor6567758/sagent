"""Shared fixtures. Tests never need a running Ollama: models are replaced by test doubles."""
import pytest

from secure_agent import AgentIdentity, Platform, Policy, RiskClass
from secure_agent.workspace import Workspace
from secure_agent.workspace_tools import WorkspaceTools
from tests.fakes import FakeOllamaServer, ScriptedProvider

ALL_TOOLS = frozenset({"search_docs", "read_logs", "create_draft", "send_external_message",
                       "create_config", "deploy", "create_public_issue"})


@pytest.fixture
def workspace(tmp_path) -> Workspace:
    """A fresh workspace folder with the sample documents and logs."""
    return Workspace(tmp_path / "workspace").seed()


@pytest.fixture
def registry(workspace):
    """The trusted registry with the sample tools, working on the temporary workspace."""
    return WorkspaceTools.build_registry(workspace)


@pytest.fixture
def platform_factory(workspace):
    """platform_factory(policy=None, registry=None): a platform with scripted models."""
    created = []

    def factory(policy=None, registry=None):
        platform = Platform.build(policy or Policy(workspace_dir=str(workspace.root)),
                                  internal=ScriptedProvider("internal"), external=ScriptedProvider("external"),
                                  registry=registry or WorkspaceTools.build_registry(workspace))
        created.append(platform)
        return platform

    yield factory
    for platform in created:
        platform.tool_gateway.close()


@pytest.fixture
def platform(platform_factory):
    return platform_factory()


@pytest.fixture
def make_identity():
    """Factory: make_identity(RiskClass.R1_ASSISTANT, tools=...)."""
    def factory(risk=RiskClass.R2_OPERATIONAL, tools=ALL_TOOLS, agent_id="agent-1"):
        return AgentIdentity(agent_id, "team-a", risk, frozenset(tools))
    return factory


@pytest.fixture
def identity(make_identity):
    return make_identity()


@pytest.fixture
def fake_ollama():
    server = FakeOllamaServer().start()
    yield server
    server.stop()


class FakeClock:
    """Injectable clock: tests move time forward instead of sleeping."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    return FakeClock()
