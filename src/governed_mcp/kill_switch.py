"""Global and per-tool operational kill switch for AI agents.

In production this state is backed by Redis or a shared control plane so an
operator can halt all agent tool executions across replicas immediately.
"""

from __future__ import annotations


class KillSwitchActiveError(RuntimeError):
    """Raised when an operator kill switch halts tool execution."""


class KillSwitch:
    """In-memory kill switch supporting global and per-tool halts."""

    def __init__(self) -> None:
        self._global_halted = False
        self._halted_tools: set[str] = set()
        self._reason: str = ""

    def halt_all(self, reason: str = "operator emergency halt") -> None:
        self._global_halted = True
        self._reason = reason

    def resume_all(self) -> None:
        self._global_halted = False
        self._reason = ""

    def halt_tool(self, tool_name: str) -> None:
        self._halted_tools.add(tool_name)

    def resume_tool(self, tool_name: str) -> None:
        self._halted_tools.discard(tool_name)

    def check(self, tool_name: str) -> None:
        if self._global_halted:
            raise KillSwitchActiveError(f"global kill switch active: {self._reason}")
        if tool_name in self._halted_tools:
            raise KillSwitchActiveError(f"kill switch active for tool {tool_name!r}")
