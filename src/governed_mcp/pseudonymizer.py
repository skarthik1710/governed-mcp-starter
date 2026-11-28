"""Keyed pseudonymization and strict field allowlisting before model exposure.

Agents and LLMs receive deterministic pseudonyms (HMAC-SHA256) and explicitly
allowlisted operational fields — never raw names, emails, or credentials.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Iterable


class KeyedPseudonymizer:
    """Replaces raw identities with deterministic, keyed pseudonyms."""

    def __init__(self, secret_key: bytes, prefix: str = "usr_") -> None:
        if not secret_key or len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes")
        self._key = secret_key
        self._prefix = prefix

    def pseudonymize(self, raw_identity: str, tenant: str) -> str:
        """Return a stable, tenant-scoped pseudonym for a raw identity."""
        msg = f"{tenant}:{raw_identity.strip().lower()}".encode("utf-8")
        digest = hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:16]
        return f"{self._prefix}{digest}"

    def sanitize_record(
        self,
        record: dict[str, Any],
        tenant: str,
        identity_field: str,
        allowed_fields: Iterable[str],
    ) -> dict[str, Any]:
        """Strip all non-allowlisted fields and replace identity_field with a pseudonym."""
        raw_id = str(record[identity_field])
        sanitized: dict[str, Any] = {
            "subject_id": self.pseudonymize(raw_id, tenant=tenant),
        }
        for field_name in allowed_fields:
            if field_name == identity_field:
                continue
            if field_name in record:
                sanitized[field_name] = record[field_name]
        return sanitized
