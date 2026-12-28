"""Console helper that makes the conversation with Ollama visible.

FOR LEARNING ONLY. says production logs must NOT contain prompts. Printing them is
acceptable in the lab because what is printed here is what the gateway already CLEANED: it is
exactly what the model receives, so you can verify that secrets and personal data are gone.
"""
import textwrap
from collections.abc import Callable

from secure_agent.llm import ChatProvider, Message, ModelReply


class ExchangePrinter:
    """Wraps a real provider, prints each request and reply, and passes everything through."""

    def __init__(self, inner: ChatProvider, route: str, printer: Callable[[str], None] = print,
                 max_chars: int = 500) -> None:
        self.inner = inner
        self.route = route
        self.printer = printer
        self.max_chars = max_chars

    @property
    def model(self) -> str:
        return self.inner.model

    @property
    def name(self) -> str:
        return self.inner.name

    def ensure_ready(self) -> None:
        """Pass through to the wrapped provider."""
        self.inner.ensure_ready()

    def generate(self, messages: list[Message], tools: list[dict] | None = None) -> ModelReply:
        """Print what the model receives (already cleaned by the gateway), call it, print the reply."""
        out = self.printer
        out(f"\n  >>> REQUEST sent to Ollama (route: {self.route}, model: {self.inner.model})")
        for message in messages:
            label = message["role"] + (f":{message['tool_name']}" if message.get("tool_name") else "")
            out(f"      [{label}]")
            if message.get("content"):
                out(self._indent(message["content"], "        | "))
            for call in message.get("tool_calls", []):
                function = call["function"]
                out(f"        | tool request: {function['name']}({function['arguments']})")
        if tools:
            names = ", ".join(t["function"]["name"] for t in tools)
            out(f"      [tools offered to the model] {names}")
        reply = self.inner.generate(messages, tools)
        out("  <<< REPLY from Ollama")
        if reply.content:
            out(self._indent(reply.content, "        | "))
        for call in reply.tool_calls:
            out(f"        | tool request: {call.name}({call.arguments})")
        return reply

    def _clip(self, text: str) -> str:
        """Shorten long text so the console stays readable."""
        text = text.strip()
        return text if len(text) <= self.max_chars else text[:self.max_chars] + " ..."

    def _indent(self, text: str, prefix: str) -> str:
        """Clip and indent text under a label."""
        return textwrap.indent(self._clip(text), prefix)
