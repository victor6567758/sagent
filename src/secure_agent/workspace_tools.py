"""Sample tools that really read and write files in the workspace folder.

Every tool is registered with an owner, a version, risk tags and a review date.
Read tools only read. Write tools have a dry-run mode that returns a PLAN and
changes nothing, so a human can approve the plan before the real action happens.
"""
import uuid

from .tools import ToolRegistry, ToolSpec
from .workspace import Workspace


class WorkspaceTools:
    """Demo tool functions. They do NOT check permissions: the tool gateway does that before calling them."""

    def __init__(self, workspace: Workspace) -> None:
        self.ws = workspace

    @classmethod
    def build_registry(cls, workspace: Workspace) -> ToolRegistry:
        """The trusted registry. The agent can use ONLY what is registered here."""
        tools = cls(workspace)
        registry = ToolRegistry()
        review = {"owner": "platform-team", "version": "1.0.0", "reviewed": True, "last_review": "2026-11-01"}
        registry.register(ToolSpec(
            "search_docs", "Search internal documents by keyword", tools.search_docs, "read",
            tags=frozenset({"reads_internal"}), params={"query": str}, **review))
        registry.register(ToolSpec(
            "read_logs", "Read the log file of a service, for example billing", tools.read_logs, "read",
            tags=frozenset({"reads_logs", "reads_internal"}), params={"service": str}, **review))
        registry.register(ToolSpec(
            "create_draft", "Save a message draft for a person to review", tools.create_draft, "write",
            tags=frozenset({"draft"}), params={"to": str, "body": str}, supports_dry_run=True, **review))
        registry.register(ToolSpec(
            "send_external_message", "Send a message to an address outside the company",
            tools.send_external_message, "external", tags=frozenset({"sends_external"}),
            params={"to": str, "body": str}, critical=True, supports_dry_run=True, **review))
        registry.register(ToolSpec(
            "create_config", "Create a configuration file", tools.create_config, "write",
            tags=frozenset({"creates_config"}), params={"name": str, "content": str},
            supports_dry_run=True, **review))
        registry.register(ToolSpec(
            "deploy", "Deploy a service to production", tools.deploy, "write",
            tags=frozenset({"deploys"}), params={"service": str}, critical=True,
            supports_dry_run=True, **review))
        registry.register(ToolSpec(
            "create_public_issue", "Open a public issue", tools.create_public_issue, "external",
            tags=frozenset({"creates_public"}), params={"title": str, "body": str},
            critical=True, supports_dry_run=True, **review))
        return registry

    # ------------------------------------------------------------------ read tools

    def search_docs(self, query: str) -> str:
        """Return the documents whose name or text contains a word of the query."""
        words = [w for w in query.lower().split() if len(w) >= 3]
        hits = []
        for path in sorted(self.ws.folder("docs").glob("*.md")):
            text = path.read_text(encoding="utf-8")
            if any(w in text.lower() or w in path.stem for w in words):
                hits.append(f"{path.name}: {text.strip()}")
        return "\n".join(hits) or "no documents found"

    def read_logs(self, service: str) -> str:
        """Return a service log. `safe_name` stops names like ../secret from leaving the folder."""
        path = self.ws.folder("logs") / f"{self.ws.safe_name(service)}.log"
        return path.read_text(encoding="utf-8") if path.exists() else "no logs"

    # ----------------------------------------------------------------- write tools

    def create_draft(self, to: str, body: str, dry_run: bool = False) -> str:
        """Save a draft for a human to review. Low risk: nothing is sent."""
        if dry_run:
            return f"[dry-run] would save a draft for {to}"
        return f"draft saved as {self._write('drafts', '.txt', f'To: {to}{chr(10)}{body}')}"

    def send_external_message(self, to: str, body: str, dry_run: bool = False) -> str:
        """Queue a message to an outside address. Data leaves the company, so this is critical."""
        if dry_run:
            return f"[dry-run] would send a message to {to}"
        # There is no mail server in the lab: "sending" puts the message into a local outbox folder.
        return f"message queued in {self._write('outbox', '.txt', f'To: {to}{chr(10)}{body}')}"

    def create_config(self, name: str, content: str, dry_run: bool = False) -> str:
        """Write a config file. Combined with deploy in one session it is blocked."""
        name = self.ws.safe_name(name)
        if dry_run:
            return f"[dry-run] would write config {name}"
        (self.ws.folder("configs") / f"{name}.conf").write_text(content, encoding="utf-8")
        return f"config {name} written"

    def deploy(self, service: str, dry_run: bool = False) -> str:
        """Record a production deployment. Critical: needs approval in R2 and R3."""
        service = self.ws.safe_name(service)
        if dry_run:
            return f"[dry-run] would deploy {service}"
        with open(self.ws.root / "deploy.log", "a", encoding="utf-8") as log:
            log.write(f"deployed {service}\n")
        return f"{service} deployed (recorded in deploy.log)"

    def create_public_issue(self, title: str, body: str, dry_run: bool = False) -> str:
        """Publish an issue anyone can read. External and critical."""
        if dry_run:
            return f"[dry-run] would open a public issue '{title}'"
        return f"public issue saved as {self._write('public_issues', '.md', f'# {title}{chr(10)}{body}')}"

    def _write(self, folder: str, suffix: str, text: str) -> str:
        """Save text under a random file name (no user input in the path) and return its relative path."""
        path = self.ws.folder(folder) / f"{uuid.uuid4().hex[:8]}{suffix}"
        path.write_text(text, encoding="utf-8")
        return f"{folder}/{path.name}"
