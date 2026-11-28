"""Interactive CLI walkthrough demonstrating governed MCP tool controls.

Run with:
    PYTHONPATH=src python3 -m governed_mcp.demo
"""

from __future__ import annotations

import json

from governed_mcp import (
    AuthorizationError,
    CallerContext,
    GovernedToolGateway,
    HashChainedAuditLog,
    KeyedPseudonymizer,
    KillSwitch,
    KillSwitchActiveError,
    LocalPolicyEvaluator,
)


def main() -> None:
    audit = HashChainedAuditLog()
    kill_switch = KillSwitch()
    gateway = GovernedToolGateway(
        policy=LocalPolicyEvaluator(),
        pseudonymizer=KeyedPseudonymizer(b"demo-only-32-byte-secret-key-001"),
        audit_log=audit,
        kill_switch=kill_switch,
    )

    print("1) Authorised read-only call (PII stripped before agent sees output):")
    agent_caller = CallerContext(
        subject="svc-license-agent",
        tenant="tenant-alpha",
        roles=frozenset({"ai-agent-reader"}),
    )
    rows = gateway.list_workspace_licenses(agent_caller)
    print(json.dumps(rows, indent=2))

    print("\n2) Unauthorised tenant call (fail-closed policy denial):")
    bad_tenant = CallerContext(
        subject="svc-license-agent",
        tenant="tenant-uncleared",
        roles=frozenset({"ai-agent-reader"}),
    )
    try:
        gateway.list_workspace_licenses(bad_tenant)
    except AuthorizationError as exc:
        print(f"   DENIED as expected -> {exc}")

    print("\n3) Operator activates global kill switch:")
    kill_switch.halt_all("maintenance window")
    try:
        gateway.list_workspace_licenses(agent_caller)
    except KillSwitchActiveError as exc:
        print(f"   HALTED as expected -> {exc}")

    print(f"\n4) Audit trail integrity ({len(audit.entries)} entries):")
    print(f"   verify_chain() -> {audit.verify_chain()}")
    for e in audit.entries:
        print(f"   #{e.seq} [{e.decision}] {e.subject}@{e.tenant} -> {e.tool} ({e.reason}) hash={e.entry_hash[:12]}...")


if __name__ == "__main__":
    main()
