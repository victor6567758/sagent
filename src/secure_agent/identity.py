"""Agent identity and scoped, short-lived tokens.

An agent needs its OWN identity. Acting "as the user" is bad because logs cannot
tell human and agent apart, the agent inherits too many rights, you cannot switch the agent
off without blocking the user, and budgets get mixed.

One broad, long-lived token for everything is an anti-pattern. If it leaks from
any single service, all services are exposed. Use ONE tiny token per task: specific tool,
resource and operation, specific agent and initiating user, short TTL, single use.
"""
import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from .risk import RiskClass


@dataclass(frozen=True)
class AgentIdentity:
    """Who the agent is: its own ID, accountable owner, risk class and the tools it may use."""
    agent_id: str                      # its own identity, NOT the user's account
    owner: str                         # linked owner (user or team) for accountability
    risk_class: RiskClass = RiskClass.R1_ASSISTANT
    allowed_tools: frozenset[str] = field(default_factory=frozenset)   # least privilege


class TokenService:
    """Issues and verifies HMAC-signed scoped tokens. A real system would use an identity provider."""

    def __init__(self, secret: bytes | None = None, clock: Callable[[], float] = time.time) -> None:
        self._secret = secret or os.urandom(32)
        self._clock = clock
        self._used: set[str] = set()
        self._revoked_agents: set[str] = set()

    def issue(self, agent_id: str, initiator: str, tool: str, resource: str,
              operation: str, ttl: int = 60) -> str:
        """Create a token valid for ONE tool, resource and operation, for this agent and user, `ttl` seconds."""
        payload = {"jti": uuid.uuid4().hex, "aid": agent_id, "usr": initiator, "tool": tool,
                   "res": resource, "op": operation, "exp": self._clock() + ttl}
        body = self._b64encode(json.dumps(payload, sort_keys=True).encode())
        return f"{body}.{self._sign(body)}"

    def verify(self, token: str, agent_id: str, initiator: str, tool: str,
               resource: str, operation: str) -> tuple[bool, str]:
        """Return (ok, reason). A valid token is consumed: it works exactly once.

        Checks run signature first, so nothing in an unsigned payload is trusted.
        """
        try:
            body, signature = token.split(".")
            if not hmac.compare_digest(signature, self._sign(body)):
                return False, "bad signature"
            payload = json.loads(self._b64decode(body))
        except (ValueError, KeyError):
            return False, "malformed token"
        if payload["exp"] < self._clock():
            return False, "token expired"
        if payload["aid"] in self._revoked_agents:
            return False, "token revoked"
        if payload["jti"] in self._used:
            return False, "token already used"
        expected = {"aid": agent_id, "usr": initiator, "tool": tool, "res": resource, "op": operation}
        for key, value in expected.items():
            if payload[key] != value:
                return False, f"token scope mismatch ({key})"
        self._used.add(payload["jti"])
        return True, "ok"

    def revoke_agent(self, agent_id: str) -> None:
        """Quick switch-off for one agent without touching its owner's access."""
        self._revoked_agents.add(agent_id)

    def _sign(self, body: str) -> str:
        """HMAC signature, so a token cannot be forged or edited without the secret."""
        return self._b64encode(hmac.new(self._secret, body.encode(), hashlib.sha256).digest())

    def _b64encode(self, data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    def _b64decode(self, text: str) -> bytes:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
