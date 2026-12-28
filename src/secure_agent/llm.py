"""Model provider for a local Ollama server.

Internal, external and combined inference: the gateway talks to models through a
tiny interface, so "internal" and "external" are just two providers. In this lab both are
served by ONE local Ollama server (that keeps the lab offline and free). In a real company the
external provider would be a vendor API; the routing and guardrail code would not change.

The agent uses Ollama's NATIVE tool calling: the model does not write JSON by hand, the server
returns structured `tool_calls`. That is far more reliable with small local models.
"""
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx
import ollama

Message = dict[str, Any]


class LLMError(RuntimeError):
    """Raised when a model cannot answer (server down, model missing, timeout)."""


@dataclass(frozen=True)
class ToolCall:
    """A tool the model asked for. The model only ASKS: the tool gateway decides."""
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelReply:
    """A model answer: text plus any tool calls it asked for."""
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class ChatProvider(Protocol):
    """Minimal interface a model backend must offer. Tests and demos can plug in fakes."""
    model: str

    @property
    def name(self) -> str: ...

    def generate(self, messages: list[Message], tools: list[dict] | None = None) -> ModelReply: ...


class OllamaProvider:
    """Chat with a local Ollama server through the official `ollama` Python client."""

    def __init__(self, model: str, host: str = "http://localhost:11434", timeout: float = 120.0) -> None:
        self.model = model
        self.host = host
        self._client = ollama.Client(host=host, timeout=timeout)

    @property
    def name(self) -> str:
        return f"ollama:{self.model}"

    def ensure_ready(self) -> None:
        """Fail early, with a message that says what to do, if Ollama or the model is missing."""
        try:
            installed = {m.model for m in self._client.list().models}
        except (ConnectionError, httpx.HTTPError, ollama.ResponseError) as exc:
            raise LLMError(f"Cannot reach Ollama at {self.host}. Start it with `ollama serve`. ({exc})") from exc
        if self.model not in installed and f"{self.model}:latest" not in installed:
            raise LLMError(f"Model '{self.model}' is not installed. Run `ollama pull {self.model}`.")

    def is_available(self) -> bool:
        """True if Ollama is reachable and the model is installed."""
        try:
            self.ensure_ready()
        except LLMError:
            return False
        return True

    def generate(self, messages: list[Message], tools: list[dict] | None = None) -> ModelReply:
        """Send messages (and optional tool descriptions) to Ollama and return its reply."""
        try:
            response = self._client.chat(model=self.model, messages=messages, tools=tools or None,
                                         options={"temperature": 0})     # repeatable answers
        except (ConnectionError, ollama.ResponseError, ollama.RequestError, httpx.HTTPError) as exc:
            raise LLMError(f"Ollama call failed: {exc}") from exc
        message = response.message
        calls = [ToolCall(c.function.name, dict(c.function.arguments or {})) for c in message.tool_calls or []]
        return ModelReply(message.content or "", calls)
