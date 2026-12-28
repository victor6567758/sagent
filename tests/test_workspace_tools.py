"""The sample tools really read and write files, safely."""
import pytest

from secure_agent.tool_gateway import SessionState
from secure_agent.workspace import Workspace


def run(platform, identity, tool, args, approver=None):
    return platform.tool_gateway.call(identity, SessionState("t", "user-1"), tool, args, approver)


def test_search_docs_reads_real_files(platform, identity):
    result = run(platform, identity, "search_docs", {"query": "vacation days"})
    assert "25 vacation days" in result.output


def test_dry_run_changes_nothing_but_approval_executes(platform, identity, workspace):
    plan = run(platform, identity, "deploy", {"service": "billing"})
    assert plan.status == "needs_approval"
    assert not (workspace.root / "deploy.log").exists()

    done = run(platform, identity, "deploy", {"service": "billing"}, approver=lambda p: True)
    assert done.status == "ok"
    assert (workspace.root / "deploy.log").read_text() == "deployed billing\n"


def test_draft_is_written_to_the_drafts_folder(platform, identity, workspace):
    run(platform, identity, "create_draft", {"to": "a@x.io", "body": "hello"})
    assert len(list((workspace.root / "drafts").glob("*.txt"))) == 1


def test_external_message_goes_to_the_outbox_only_after_approval(platform, identity, workspace):
    args = {"to": "partner@example.com", "body": "hi"}
    assert run(platform, identity, "send_external_message", args).status == "needs_approval"
    assert not (workspace.root / "outbox").exists()
    assert run(platform, identity, "send_external_message", args, approver=lambda p: True).status == "ok"
    assert len(list((workspace.root / "outbox").glob("*.txt"))) == 1


@pytest.mark.parametrize("name", ["../../etc/passwd", "a/b", "", "x" * 41, "name.conf", "a b"])
def test_names_cannot_escape_the_workspace(platform, identity, name):
    result = run(platform, identity, "read_logs", {"service": name})
    assert result.status == "error"          # the tool refused, the agent loop keeps running


def test_safe_name_accepts_normal_names(workspace):
    assert workspace.safe_name("billing-service_2") == "billing-service_2"


def test_seed_never_overwrites_existing_files(tmp_path):
    workspace = Workspace(tmp_path).seed()
    doc = tmp_path / "docs" / "vacation.md"
    doc.write_text("my own text")
    workspace.seed()
    assert doc.read_text() == "my own text"
