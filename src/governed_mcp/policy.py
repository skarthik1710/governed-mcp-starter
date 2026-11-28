"""Fail-closed authorization policy clients (OPA HTTP sidecar + local mirror).

Design rule: if the policy engine is unreachable, misconfigured, or returns an
unexpected response, the decision MUST fail closed (allow=False).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Protocol


class AuthorizationError(PermissionError):
    """Raised when a tool call is denied by policy or policy fails closed."""


@dataclass(frozen=True)
class CallerContext:
    """Verified caller identity extracted from a signed token (never request body)."""

    subject: str
    tenant: str
    roles: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class PolicyDecision:
    allow: bool
    reason: str


class PolicyEvaluator(Protocol):
    def evaluate(self, caller: CallerContext, tool: str, operation: str = "READ") -> PolicyDecision:
        ...


class LocalPolicyEvaluator:
    """Deterministic local mirror of policy/agent_authz.rego for dev & contract tests."""

    def __init__(
        self,
        read_only_tools: set[str] | None = None,
        cleared_tenants: set[str] | None = None,
        allowed_roles: set[str] | None = None,
    ) -> None:
        self.read_only_tools = read_only_tools or {
            "list_workspace_licenses",
            "get_security_posture",
        }
        self.cleared_tenants = cleared_tenants or {"tenant-alpha", "tenant-beta"}
        self.allowed_roles = allowed_roles or {"ai-agent-reader", "security-auditor"}

    def evaluate(self, caller: CallerContext, tool: str, operation: str = "READ") -> PolicyDecision:
        if operation != "READ":
            return PolicyDecision(False, f"operation {operation!r} denied: read-only boundary")
        if tool not in self.read_only_tools:
            return PolicyDecision(False, f"tool {tool!r} not on allowlist")
        if caller.tenant not in self.cleared_tenants:
            return PolicyDecision(False, f"tenant {caller.tenant!r} not cleared")
        if not (caller.roles & self.allowed_roles):
            return PolicyDecision(False, "caller lacks required role")
        return PolicyDecision(True, "allowed by policy")


class OPAPolicyClient:
    """Fail-closed HTTP client for a pod-local Open Policy Agent (OPA) sidecar."""

    def __init__(
        self,
        opa_url: str = "http://127.0.0.1:8181/v1/data/governed_mcp/authz/allow",
        timeout_seconds: float = 1.5,
    ) -> None:
        self.opa_url = opa_url
        self.timeout_seconds = timeout_seconds

    def evaluate(self, caller: CallerContext, tool: str, operation: str = "READ") -> PolicyDecision:
        payload = json.dumps(
            {
                "input": {
                    "subject": caller.subject,
                    "tenant": caller.tenant,
                    "caller_roles": sorted(caller.roles),
                    "tool": tool,
                    "operation": operation,
                }
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.opa_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                if resp.status != 200:
                    return PolicyDecision(False, f"OPA returned HTTP {resp.status} (fail-closed)")
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            return PolicyDecision(False, f"OPA unreachable ({type(exc).__name__}); failed closed")

        result = body.get("result")
        if result is True:
            return PolicyDecision(True, "allowed by OPA")
        return PolicyDecision(False, "denied by OPA")
