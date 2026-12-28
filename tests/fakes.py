"""Test doubles. They live in the tests only: the real code contains no stubs.

* ScriptedProvider: a stand-in for a language model that returns prepared answers and records
  everything it receives, so tests can PROVE that secrets never reached the model.
* FakeOllamaServer: a tiny HTTP server that speaks the Ollama REST protocol, so the real
  `ollama` client library (and our OllamaProvider) can be tested over a real socket.
"""
import json
import threading
from collections import deque
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from secure_agent.llm import Message, ModelReply, ToolCall


def say(text: str) -> ModelReply:
    return ModelReply(text)


def ask_tool(name: str, **arguments: Any) -> ModelReply:
    return ModelReply("", [ToolCall(name, arguments)])


class ScriptedProvider:
    def __init__(self, model: str = "scripted", script: list[ModelReply | str] | None = None,
                 responder: Callable[[list[Message]], ModelReply | str] | None = None) -> None:
        self.model = model
        self.script = list(script or [])
        self.responder = responder
        self.calls: list[list[Message]] = []          # messages of every request
        self.tools_seen: list[list[dict] | None] = []  # tools offered with every request

    @property
    def name(self) -> str:
        return f"scripted:{self.model}"

    def ensure_ready(self) -> None:
        return None

    def generate(self, messages: list[Message], tools: list[dict] | None = None) -> ModelReply:
        self.calls.append([dict(m) for m in messages])
        self.tools_seen.append(tools)
        if self.script:
            reply = self.script.pop(0)
        elif self.responder:
            reply = self.responder(messages)
        else:
            last_user = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
            reply = f"SCRIPTED ANSWER to: {last_user[:200]}"
        return ModelReply(reply) if isinstance(reply, str) else reply


class FakeOllamaServer:
    """Speaks just enough of the Ollama REST API: GET /api/tags and POST /api/chat."""

    def __init__(self, models: tuple[str, ...] = ("llama3.2:latest",)) -> None:
        self.models = list(models)
        self.chat_requests: list[dict] = []
        self.replies: deque[dict] = deque()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:   # keep test output quiet
                return

            def _send(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    models = [{"name": m, "model": m, "modified_at": "2026-01-01T00:00:00Z",
                               "digest": "abc", "size": 1, "details": {}} for m in outer.models]
                    self._send(200, {"models": models})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path != "/api/chat":
                    self._send(404, {"error": "not found"})
                    return
                outer.chat_requests.append(body)
                if body["model"] not in outer.models and f"{body['model']}:latest" not in outer.models:
                    self._send(404, {"error": f"model '{body['model']}' not found"})
                    return
                reply = outer.replies.popleft() if outer.replies else {"content": "ok"}
                message = {"role": "assistant", "content": reply.get("content", "")}
                if reply.get("tool_calls"):
                    message["tool_calls"] = [{"function": {"name": n, "arguments": a}}
                                             for n, a in reply["tool_calls"]]
                self._send(200, {"model": body["model"], "created_at": "2026-01-01T00:00:00Z",
                                 "message": message, "done": True, "done_reason": "stop"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def queue_reply(self, content: str = "", tool_calls: list[tuple[str, dict]] | None = None) -> None:
        self.replies.append({"content": content, "tool_calls": tool_calls or []})

    def start(self) -> "FakeOllamaServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
