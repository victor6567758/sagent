"""A small sandbox for agent-written Python.

If an agent runs code, it needs a sandbox. This module shows the IDEAS: static
check before running, a separate process, an empty environment, a temporary working
directory, CPU and memory limits, and a timeout.

It is a TEACHING DEMO, not a security boundary. Production systems use containers, gVisor or
micro-VMs plus a network allow-list. The limits below work on Linux and macOS only.
"""
import ast
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

FORBIDDEN_MODULES = {"os", "subprocess", "socket", "shutil", "ctypes", "sys", "pathlib", "urllib", "requests"}
FORBIDDEN_CALLS = {"open", "eval", "exec", "compile", "__import__", "input"}


@dataclass
class SandboxResult:
    """Outcome of a sandboxed run. `violations` lists why code was refused or stopped."""
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    timed_out: bool = False
    violations: list[str] = field(default_factory=list)


class Sandbox:
    """Static check plus restricted execution of agent-written Python."""

    def __init__(self, timeout: float = 3.0, memory_mb: int = 256, monitor=None) -> None:
        self.timeout = timeout
        self.memory_mb = memory_mb
        self.monitor = monitor    # optional Monitor that receives "sandbox_violation" signals

    def run(self, code: str, agent_id: str = "") -> SandboxResult:
        """Check, then run `code` in a separate, restricted process. Refused code never starts."""
        problems = self.check(code)
        if problems:
            if self.monitor is not None:
                self.monitor.record("sandbox_violation", agent_id)  # monitoring signal
            return SandboxResult(False, violations=problems)

        # env={} hides secrets in environment variables; the temp dir hides real files.
        with tempfile.TemporaryDirectory() as workdir:
            try:
                completed = subprocess.run(
                    [sys.executable, "-I", "-c", code],             # -I: isolated mode
                    cwd=workdir, env={}, capture_output=True, text=True, timeout=self.timeout,
                    preexec_fn=self._apply_limits() if os.name == "posix" else None,
                )
            except subprocess.TimeoutExpired:
                return SandboxResult(False, timed_out=True, violations=["timeout"])
        return SandboxResult(completed.returncode == 0, completed.stdout, completed.stderr, completed.returncode)

    def check(self, code: str) -> list[str]:
        """Reject obviously dangerous code BEFORE it runs (forbidden imports and calls)."""
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            return [f"syntax error: {exc.msg}"]
        problems: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                problems += [f"forbidden import: {alias.name}" for alias in node.names
                             if alias.name.split(".")[0] in FORBIDDEN_MODULES]
            elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in FORBIDDEN_MODULES:
                problems.append(f"forbidden import: {node.module}")
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id in FORBIDDEN_CALLS):
                problems.append(f"forbidden call: {node.func.id}()")
        return problems

    def _apply_limits(self):
        """Return a function that sets resource limits inside the child process (POSIX only)."""
        memory_bytes = self.memory_mb * 2**20
        cpu_seconds = int(self.timeout) + 1

        def apply() -> None:
            import resource
            resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
            resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
        return apply
