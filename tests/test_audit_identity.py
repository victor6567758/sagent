"""Safe logs, agent identity and scoped tokens."""
import json

import pytest

from secure_agent.audit import AuditLogger
from secure_agent.identity import TokenService


# ------------------------------------------------------------------------- audit
def test_forbidden_fields_are_replaced_by_fingerprints():
    record = AuditLogger().log("llm_request", prompt="my password=hunter22", agent_id="a1")
    assert "prompt" not in record and "prompt_fp" in record
    assert "hunter22" not in json.dumps(record)


def test_other_strings_are_scrubbed():
    record = AuditLogger().log("note", note="user a@x.io failed")
    assert "a@x.io" not in record["note"]


def test_audit_writes_json_lines(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLogger(str(path)).log("first", agent_id="a1")
    assert json.loads(path.read_text())["event"] == "first"


# ------------------------------------------------------------------------ tokens
ARGS = ("agent-1", "user-1", "read_logs", "billing", "read")


@pytest.fixture
def tokens(clock):
    return TokenService(secret=b"k" * 32, clock=clock)


def test_valid_token_is_accepted(tokens):
    assert tokens.verify(tokens.issue(*ARGS), *ARGS) == (True, "ok")


def test_token_is_single_use(tokens):
    token = tokens.issue(*ARGS)
    tokens.verify(token, *ARGS)
    assert tokens.verify(token, *ARGS) == (False, "token already used")


def test_token_expires(tokens, clock):
    token = tokens.issue(*ARGS, ttl=30)
    clock.now += 31
    assert tokens.verify(token, *ARGS) == (False, "token expired")


@pytest.mark.parametrize("other", [
    ("agent-1", "user-1", "read_logs", "payments", "read"),    # other resource
    ("agent-1", "user-1", "read_logs", "billing", "write"),    # other operation
    ("agent-1", "user-2", "read_logs", "billing", "read"),     # other initiating user
    ("agent-2", "user-1", "read_logs", "billing", "read"),     # other agent
])
def test_token_scope_is_enforced(tokens, other):
    ok, reason = tokens.verify(tokens.issue(*ARGS), *other)
    assert not ok and "scope mismatch" in reason


def test_tampered_token_is_rejected(tokens):
    assert not tokens.verify("x" + tokens.issue(*ARGS), *ARGS)[0]


def test_revoking_an_agent_invalidates_its_tokens(tokens):
    token = tokens.issue(*ARGS)
    tokens.revoke_agent("agent-1")
    assert tokens.verify(token, *ARGS) == (False, "token revoked")
