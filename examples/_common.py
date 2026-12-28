"""Small helpers shared by the example scripts. Nothing here is part of the library."""
from pathlib import Path

from secure_agent import AgentIdentity, Platform, Policy, RiskClass
from secure_agent.cli.display import ExchangePrinter
from secure_agent.llm import LLMError, OllamaProvider

ALL_TOOLS = frozenset({"search_docs", "read_logs", "create_draft", "send_external_message",
                       "create_config", "deploy", "create_public_issue"})


class Example:
    """Helpers shared by the example scripts. Pass `model` and `host` to use another Ollama setup."""

    def __init__(self, model: str = "llama3.2", host: str = "http://localhost:11434",
                 workspace: Path = Path(__file__).parent / "workspace") -> None:
        self.model = model        # any tool-capable model you pulled with `ollama pull`
        self.host = host
        self.workspace = workspace

    def title(self, text: str) -> None:
        """Print a section heading."""
        print(f"\n{'=' * 78}\n{text}\n{'=' * 78}")

    def approve(self, plan: dict) -> bool:
        """A stand-in for a human reviewer: show the dry-run plan and say yes."""
        print("    reviewer sees the plan:", plan["plan"])
        return True

    def identity(self, agent_id: str = "example-agent") -> AgentIdentity:
        """An R2 agent identity that may use every sample tool."""
        return AgentIdentity(agent_id, "team-a", RiskClass.R2_OPERATIONAL, ALL_TOOLS)

    def offline_platform(self) -> Platform:
        """A platform for examples that never call a model (the providers are created, not used)."""
        return Platform.build(Policy(name_hints=["Alice Example"], workspace_dir=str(self.workspace)))

    def live_platform(self) -> Platform:
        """A platform backed by a real local Ollama model. Prints every request the model receives."""
        policy = Policy(ollama_url=self.host, internal_model=self.model, external_model=self.model,
                        name_hints=["Alice Example"], workspace_dir=str(self.workspace))
        internal = OllamaProvider(self.model, self.host)
        try:
            internal.ensure_ready()
        except LLMError as exc:
            raise SystemExit(str(exc)) from None
        external = OllamaProvider(self.model, self.host)
        return Platform.build(policy, internal=ExchangePrinter(internal, "internal"),
                              external=ExchangePrinter(external, "external"))
