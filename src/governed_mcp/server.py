"""Governed read-only MCP tool gateway and optional FastMCP server wrapper.

Every tool invocation flows through the same fixed control pipeline:
    1. Kill switch check
    2. Fail-closed policy evaluation (role + tenant + tool allowlist + READ-only)
    3. Tamper-evident audit record (both ALLOW and DENY decisions are logged)
    4. Read-only data fetch
    5. Keyed pseudonymization + strict field allowlist before returning to caller
"""

from __future__ import annotations

from typing import Any

from governed_mcp.audit import HashChainedAuditLog
from governed_mcp.kill_switch import KillSwitch, KillSwitchActiveError
from governed_mcp.policy import AuthorizationError, CallerContext, PolicyEvaluator
from governed_mcp.pseudonymizer import KeyedPseudonymizer


# Sample synthetic tenant records illustrating raw enterprise data containing PII
# (full_name, email, phone) that MUST NEVER reach an AI agent or LLM.
SAMPLE_LICENSE_DATA: dict[str, list[dict[str, Any]]] = {
    "tenant-alpha": [
        {
            "email": "alice.chen@alpha.example",
            "full_name": "Alice Chen",
            "phone": "+1-555-0101",
            "license_tier": "Enterprise Plus",
            "days_since_last_login": 64,
            "is_admin": False,
            "storage_gb": 1.2,
        },
        {
            "email": "bob.patel@alpha.example",
            "full_name": "Bob Patel",
            "phone": "+1-555-0102",
            "license_tier": "Enterprise Plus",
            "days_since_last_login": 1,
            "is_admin": True,
            "storage_gb": 84.5,
        },
    ]
}

LICENSE_ALLOWED_FIELDS = (
    "license_tier",
    "days_since_last_login",
    "is_admin",
    "storage_gb",
)


class GovernedToolGateway:
    """Enforces kill switch, fail-closed policy, audit, and PII stripping on every call."""

    def __init__(
        self,
        policy: PolicyEvaluator,
        pseudonymizer: KeyedPseudonymizer,
        audit_log: HashChainedAuditLog,
        kill_switch: KillSwitch,
        license_store: dict[str, list[dict[str, Any]]] | None = None,
    ) -> None:
        self.policy = policy
        self.pseudonymizer = pseudonymizer
        self.audit_log = audit_log
        self.kill_switch = kill_switch
        self._license_store = license_store if license_store is not None else SAMPLE_LICENSE_DATA

    def _authorize_and_audit(self, caller: CallerContext, tool: str, operation: str = "READ") -> None:
        try:
            self.kill_switch.check(tool)
        except KillSwitchActiveError as exc:
            self.audit_log.record(
                subject=caller.subject,
                tenant=caller.tenant,
                tool=tool,
                operation=operation,
                decision="HALTED",
                reason=str(exc),
            )
            raise

        decision = self.policy.evaluate(caller, tool=tool, operation=operation)
        self.audit_log.record(
            subject=caller.subject,
            tenant=caller.tenant,
            tool=tool,
            operation=operation,
            decision="ALLOW" if decision.allow else "DENY",
            reason=decision.reason,
        )
        if not decision.allow:
            raise AuthorizationError(decision.reason)

    def list_workspace_licenses(self, caller: CallerContext) -> list[dict[str, Any]]:
        """Read-only tool returning pseudonymised license usage (zero PII)."""
        self._authorize_and_audit(caller, tool="list_workspace_licenses", operation="READ")
        raw_rows = self._license_store.get(caller.tenant, [])
        return [
            self.pseudonymizer.sanitize_record(
                row,
                tenant=caller.tenant,
                identity_field="email",
                allowed_fields=LICENSE_ALLOWED_FIELDS,
            )
            for row in raw_rows
        ]

    def write_license_change(self, caller: CallerContext, subject_id: str, new_tier: str) -> None:
        """Intentionally blocked write path demonstrating read-only enforcement."""
        self._authorize_and_audit(caller, tool="write_license_change", operation="WRITE")


def create_fastmcp_server(gateway: GovernedToolGateway):
    """Wrap GovernedToolGateway as a FastMCP server (requires optional `fastmcp` extra)."""
    from fastmcp import FastMCP  # type: ignore[import-not-found]

    mcp = FastMCP("governed-enterprise-tools")

    @mcp.tool()
    def list_workspace_licenses(subject: str, tenant: str, roles: list[str]) -> list[dict[str, Any]]:
        """Return pseudonymised workspace license usage for an authorised caller."""
        # In production, extract CallerContext from a cryptographically verified OIDC/JWT token
        # on the transport layer rather than trusting tool arguments.
        caller = CallerContext(subject=subject, tenant=tenant, roles=frozenset(roles))
        return gateway.list_workspace_licenses(caller)

    return mcp
