"""A small folder on disk that the sample tools work with.

The tools read real documents and logs from it and write real files into it (drafts, an outbox,
configs, a deploy log). Nothing leaves your machine, but every effect is visible in the folder,
so you can SEE what an agent did.

Validate arguments: a tool argument such as a service or config name must never be
able to escape this folder (for example "../../etc/passwd"). Names are checked with a strict
pattern instead of being trusted.
"""
import re
from pathlib import Path

_SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

SAMPLE_DOCS = {
    "vacation.md": "Public handbook: employees get 25 vacation days per year.\n",
    "roadmap.md": "Confidential roadmap: launch of the new billing system in August.\n",
}
SAMPLE_LOGS = {
    "billing.log": (
        "2026-01-10 ERROR payment failed for customer jane.doe@example.com\n"
        "2026-01-10 INFO retry with Authorization: Bearer sk_live_abcdef123456\n"
        "2026-01-10 ERROR timeout calling 10.1.2.3\n"
    ),
}


class Workspace:
    """A folder the sample tools may read and write. Tools get paths only through this class."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def seed(self) -> "Workspace":
        """Create the sample documents and logs (existing files are never overwritten)."""
        for folder, files in (("docs", SAMPLE_DOCS), ("logs", SAMPLE_LOGS)):
            (self.root / folder).mkdir(parents=True, exist_ok=True)
            for name, text in files.items():
                target = self.root / folder / name
                if not target.exists():
                    target.write_text(text, encoding="utf-8")
        return self

    def safe_name(self, value: str) -> str:
        """Allow only letters, digits, '-' and '_' so a name can never become a path."""
        if not _SAFE_NAME.fullmatch(value):
            raise ValueError(f"invalid name {value!r}: use 1-40 letters, digits, '-' or '_'")
        return value

    def folder(self, name: str) -> Path:
        """Return a sub-folder of the workspace, creating it if needed. `name` is a fixed string, never user input."""
        path = self.root / name
        path.mkdir(parents=True, exist_ok=True)
        return path
