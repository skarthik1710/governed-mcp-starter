"""Automated security contract tests for governed-mcp-starter.

These tests enforce security invariants in CI rather than by convention:
  1. Fail-closed policy enforcement (roles, tenants, read-only boundary, dead OPA sidecar)
  2. Zero raw PII leakage before data reaches any agent or LLM
  3. Global and per-tool kill switch enforcement
  4. Tamper-evident hash-chained audit trail verification
"""

from __future__ import annotations

import dataclasses
import json
import pytest

from governed_mcp import (
    AuthorizationError,
    CallerContext,
    GovernedToolGateway,
    HashChainedAuditLog,
    KeyedPseudonymizer,
    KillSwitch,
    KillSwitchActiveError,
    LocalPolicyEvaluator,
    OPAPolicyClient,
)


TEST_KEY = b"unit-test-secret-key-32-bytes-00"


@pytest.fixture
def setup_gateway():
    audit = HashChainedAuditLog()
    kill_switch = KillSwitch()
    gateway = GovernedToolGateway(
        policy=LocalPolicyEvaluator(),
        pseudonymizer=KeyedPseudonymizer(TEST_KEY),
        audit_log=audit,
        kill_switch=kill_switch,
    )
    return gateway, audit, kill_switch


def test_authorised_read_strips_all_raw_pii(setup_gateway):
    gateway, audit, _ = setup_gateway
    caller = CallerContext("svc-agent", "tenant-alpha", frozenset({"ai-agent-reader"}))

    rows = gateway.list_workspace_licenses(caller)
    assert len(rows) == 2

    serialised = json.dumps(rows)
    for forbidden_pii in ("alice.chen@alpha.example", "Alice Chen", "bob.patel@alpha.example", "Bob Patel", "+1-555-0101"):
        assert forbidden_pii not in serialised

    for row in rows:
        assert row["subject_id"].startswith("usr_")
        assert set(row.keys()) == {"subject_id", "license_tier", "days_since_last_login", "is_admin", "storage_gb"}

    assert len(audit.entries) == 1
    assert audit.entries[0].decision == "ALLOW"
    assert audit.verify_chain() is True


def test_unauthorised_role_fails_closed(setup_gateway):
    gateway, audit, _ = setup_gateway
    caller = CallerContext("svc-guest", "tenant-alpha", frozenset({"viewer"}))

    with pytest.raises(AuthorizationError, match="role"):
        gateway.list_workspace_licenses(caller)

    assert audit.entries[-1].decision == "DENY"
    assert audit.verify_chain() is True


def test_uncleared_tenant_fails_closed(setup_gateway):
    gateway, audit, _ = setup_gateway
    caller = CallerContext("svc-agent", "tenant-unknown", frozenset({"ai-agent-reader"}))

    with pytest.raises(AuthorizationError, match="tenant"):
        gateway.list_workspace_licenses(caller)

    assert audit.entries[-1].decision == "DENY"


def test_write_operation_denied_by_read_only_boundary(setup_gateway):
    gateway, audit, _ = setup_gateway
    caller = CallerContext("svc-agent", "tenant-alpha", frozenset({"ai-agent-reader"}))

    with pytest.raises(AuthorizationError, match="read-only"):
        gateway.write_license_change(caller, "usr_1234", "Basic")

    assert audit.entries[-1].decision == "DENY"
    assert audit.entries[-1].operation == "WRITE"


def test_unreachable_opa_sidecar_fails_closed():
    opa = OPAPolicyClient(opa_url="http://127.0.0.1:1/v1/data/governed_mcp/authz/allow", timeout_seconds=0.2)
    caller = CallerContext("svc-agent", "tenant-alpha", frozenset({"ai-agent-reader"}))

    decision = opa.evaluate(caller, tool="list_workspace_licenses", operation="READ")
    assert decision.allow is False
    assert "failed closed" in decision.reason.lower()


def test_global_and_per_tool_kill_switches_halt_execution(setup_gateway):
    gateway, audit, kill_switch = setup_gateway
    caller = CallerContext("svc-agent", "tenant-alpha", frozenset({"ai-agent-reader"}))

    kill_switch.halt_tool("list_workspace_licenses")
    with pytest.raises(KillSwitchActiveError):
        gateway.list_workspace_licenses(caller)
    assert audit.entries[-1].decision == "HALTED"

    kill_switch.resume_tool("list_workspace_licenses")
    assert len(gateway.list_workspace_licenses(caller)) == 2

    kill_switch.halt_all("incident response")
    with pytest.raises(KillSwitchActiveError):
        gateway.list_workspace_licenses(caller)
    assert audit.entries[-1].decision == "HALTED"
    assert audit.verify_chain() is True


def test_audit_chain_detects_tampering(setup_gateway):
    gateway, audit, _ = setup_gateway
    caller = CallerContext("svc-agent", "tenant-alpha", frozenset({"ai-agent-reader"}))

    gateway.list_workspace_licenses(caller)
    gateway.list_workspace_licenses(caller)
    assert audit.verify_chain() is True

    # Simulate an attacker altering an earlier audit record's decision in memory.
    tampered = dataclasses.replace(audit._entries[0], decision="DENY")
    audit._entries[0] = tampered
    assert audit.verify_chain() is False


def test_pseudonymizer_is_deterministic_per_tenant_and_isolated_across_tenants():
    p = KeyedPseudonymizer(TEST_KEY)
    id_a1 = p.pseudonymize("Alice.Chen@example.com", tenant="tenant-alpha")
    id_a2 = p.pseudonymize("  alice.chen@example.com ", tenant="tenant-alpha")
    id_b = p.pseudonymize("alice.chen@example.com", tenant="tenant-beta")

    assert id_a1 == id_a2
    assert id_a1 != id_b
