"""Interactive chat with a secure agent backed by a local Ollama model.

Type text with fake emails or passwords and watch what Ollama actually receives.
Commands:  /audit  show recent audit events  |  /kill  switch this agent off  |  /quit
"""
import argparse
import json

from secure_agent import AgentIdentity, Platform, Policy, RiskClass, SecureAgent
from secure_agent.cli.display import ExchangePrinter
from secure_agent.llm import LLMError, OllamaProvider

AGENT_ID = "chat-agent"
USER_ID = "local-user"
TOOLS = frozenset({"search_docs", "read_logs", "create_draft", "send_external_message", "deploy"})


class Chat:
    """One chat session: a platform, one agent identity and a read-eval loop."""

    def __init__(self, platform: Platform, risk_class: RiskClass) -> None:
        self.platform = platform
        self.identity = AgentIdentity(AGENT_ID, USER_ID, risk_class, TOOLS)
        self.agent = SecureAgent(self.identity, USER_ID, platform.gateway,
                                 platform.tool_gateway, platform.registry)

    @classmethod
    def from_command_line(cls) -> "Chat":
        """Read the options, check that Ollama is ready and build the chat."""
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--model", default="llama3.2")
        parser.add_argument("--host", default="http://localhost:11434")
        parser.add_argument("--risk", default="R2", choices=[r.value for r in RiskClass])
        parser.add_argument("--workspace", default="workspace")
        parser.add_argument("--audit-file", default="audit.jsonl")
        parser.add_argument("--hide-exchange", action="store_true", help="do not print what is sent to Ollama")
        args = parser.parse_args()

        policy = Policy(ollama_url=args.host, internal_model=args.model, external_model=args.model,
                        workspace_dir=args.workspace, audit_path=args.audit_file)
        internal = OllamaProvider(args.model, args.host)
        try:
            internal.ensure_ready()
        except LLMError as exc:
            raise SystemExit(str(exc)) from None
        external = OllamaProvider(args.model, args.host)
        if not args.hide_exchange:
            internal, external = ExchangePrinter(internal, "internal"), ExchangePrinter(external, "external")
        platform = Platform.build(policy, internal=internal, external=external)
        print(f"Secure agent ready (model={args.model}, risk={args.risk}). Audit file: {args.audit_file}")
        return cls(platform, RiskClass(args.risk))

    @classmethod
    def main(cls) -> None:
        """Command entry point (`secure-agent-chat`)."""
        cls.from_command_line().run()

    def run(self) -> None:
        """Read lines until /quit, handling the slash commands and sending the rest to the agent."""
        while True:
            text = input("\nyou> ").strip()
            if text == "/quit":
                break
            if text == "/audit":
                self._show_audit()
            elif text == "/kill":
                self.platform.killswitch.disable_agent(AGENT_ID)
                print("agent disabled")
            elif text:
                result = self.agent.run(text, approver=self.ask_human)
                print(f"agent[{result.status}]> {result.answer}")
        self.platform.tool_gateway.close()

    def ask_human(self, plan: dict) -> bool:
        """A critical action waits for a person. The plan comes from a dry run."""
        return input(f"  APPROVE? {plan['plan']} [y/N] ").strip().lower() == "y"

    def _show_audit(self) -> None:
        """Print the last five audit events."""
        for event in self.platform.audit.events[-5:]:
            print(json.dumps(event))


if __name__ == "__main__":
    Chat.main()
