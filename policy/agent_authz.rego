# Deny-by-default authorization policy for governed MCP tool servers.
# Every tool call must satisfy caller role, tenant clearance, and explicit tool allowlist.

package governed_mcp.authz

default allow := false

# Explicit allowlist of read-only tools exposed to AI agents.
read_only_tools := {
    "list_workspace_licenses",
    "get_security_posture",
}

# Tenants cleared for agentic analysis.
cleared_tenants := {
    "tenant-alpha",
    "tenant-beta",
}

# Roles permitted to invoke read-only advisory tools.
allowed_roles := {
    "ai-agent-reader",
    "security-auditor",
}

allow if {
    input.tool in read_only_tools
    input.tenant in cleared_tenants
    some role in input.caller_roles
    role in allowed_roles
    input.operation == "READ"
}

# Human reviewers who request a de-pseudonymization lookup must hold reviewer privileges.
default allow_identity_lookup := false

allow_identity_lookup if {
    input.tenant in cleared_tenants
    "human-reviewer" in input.caller_roles
    input.reason != ""
}
