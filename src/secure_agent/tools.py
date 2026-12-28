"""Trusted tool registry.

The FORBIDDEN pattern is an agent that discovers an MCP server on its own, reads
its description and starts calling it. The CORRECT pattern is a registry: every tool has an
owner, a version and a security review, and the agent only sees tools that are registered
AND allowed for its identity.
"""
from collections.abc import Callable
from dataclasses import dataclass, field


class RegistryError(ValueError):
    """Raised when a tool does not meet the registry rules."""


_JSON_TYPES = {str: "string", int: "integer", float: "number", bool: "boolean"}


@dataclass
class ToolSpec:
    """Registry entry: the function plus the metadata the gateway needs to judge each call."""
    name: str
    description: str
    fn: Callable[..., str]
    kind: str                                   # "read" | "write" | "external" (leaves the company)
    owner: str
    version: str
    tags: frozenset[str] = frozenset()          # risk tags used by combination rules
    params: dict[str, type] = field(default_factory=dict)   # required arguments and their types
    critical: bool = False                      # needs a human in R2 / R3
    supports_dry_run: bool = False              # write tools must be able to show a plan first
    reviewed: bool = False                      # has the security review been done?
    last_review: str = ""
    max_data_class: int = 3                     # highest data class this tool may handle
    known_risks: list[str] = field(default_factory=list)

    def ollama_schema(self) -> dict:
        """Describe a tool to the model in the format Ollama expects for native tool calling.

        The model only sees name, description and parameters. It never sees owners, tags or rules.
        """
        properties = {name: {"type": _JSON_TYPES.get(kind, "string")} for name, kind in self.params.items()}
        return {"type": "function", "function": {
            "name": self.name, "description": self.description,
            "parameters": {"type": "object", "properties": properties, "required": list(self.params)}}}


class ToolRegistry:
    """The list of trusted tools. Nothing outside it can be called."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        """Add a tool, but only if it has an owner, a version, a security review and (for writes) a dry run."""
        if spec.kind not in ("read", "write", "external"):
            raise RegistryError("kind must be read, write or external")
        if not (spec.owner and spec.version and spec.description):
            raise RegistryError("tool needs an owner, a version and a description")
        if not spec.reviewed:
            raise RegistryError(f"tool '{spec.name}' has no security review and is not trusted")
        if spec.kind != "read" and not spec.supports_dry_run:
            # "plan before execute" is only possible if the tool has a dry-run mode.
            raise RegistryError(f"write tool '{spec.name}' must support dry_run")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        """Look up a tool; None means it is not trusted."""
        return self._tools.get(name)

    def names(self) -> list[str]:
        """All registered tool names."""
        return sorted(self._tools)

    def visible_to(self, allowed: frozenset[str]) -> list[ToolSpec]:
        """The agent only sees registered tools that its identity may use."""
        return [spec for name, spec in sorted(self._tools.items()) if name in allowed]

    def schemas_for(self, allowed: frozenset[str]) -> list[dict]:
        """The tool descriptions that are sent to the model (only the allowed tools)."""
        return [spec.ollama_schema() for spec in self.visible_to(allowed)]
