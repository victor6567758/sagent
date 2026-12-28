"""Wires all components together.

Reference architecture: the agent never talks to models, tools or external
services directly. Everything it can reach is created here and handed to it through gateways.
"""
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .audit import AuditLogger
from .config import Policy
from .detectors import Detector
from .gateway import AIGateway
from .identity import TokenService
from .llm import ChatProvider, OllamaProvider
from .monitor import KillSwitch, Monitor
from .tool_gateway import ToolGateway
from .tools import ToolRegistry
from .workspace import Workspace
from .workspace_tools import WorkspaceTools


@dataclass
class Platform:
    """Bundle of all wired components. The agent receives only the gateways from it."""
    policy: Policy
    audit: AuditLogger
    killswitch: KillSwitch
    monitor: Monitor
    tokens: TokenService
    registry: ToolRegistry
    gateway: AIGateway
    tool_gateway: ToolGateway
    internal: ChatProvider
    external: ChatProvider

    @classmethod
    def build(cls, policy: Policy | None = None, *, internal: ChatProvider | None = None,
              external: ChatProvider | None = None, registry: ToolRegistry | None = None,
              clock: Callable[[], float] = time.time) -> "Platform":
        """Create a ready-to-use platform.

        By default both model routes use the local Ollama server from the policy, and the tools work
        on the workspace folder from the policy. Pass your own providers or registry to change that.
        """
        policy = policy or Policy()
        internal = internal or OllamaProvider(policy.internal_model, policy.ollama_url)
        external = external or OllamaProvider(policy.external_model, policy.ollama_url)
        registry = registry or WorkspaceTools.build_registry(Workspace(Path(policy.workspace_dir)).seed())

        detector = Detector.from_policy(policy)
        audit = AuditLogger(policy.audit_path, detector)
        killswitch = KillSwitch()
        monitor = Monitor(killswitch, clock=clock)
        tokens = TokenService(clock=clock)
        gateway = AIGateway(policy, internal, external, audit, killswitch, monitor, clock, detector)
        tool_gateway = ToolGateway(registry, tokens, policy, audit, killswitch, monitor, clock, detector)
        return cls(policy, audit, killswitch, monitor, tokens, registry, gateway, tool_gateway,
                   internal, external)
