"""Tamper-evident, hash-chained append-only audit log.

Each entry hashes its own metadata together with the previous entry's hash.
Any post-hoc modification or deletion breaks verification immediately.
Audit entries are content-free by default (no raw PII or prompts stored).
"""

from __future__ import annotations

import datetime
import hashlib
import json
from dataclasses import asdict, dataclass


GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp_utc: str
    subject: str
    tenant: str
    tool: str
    operation: str
    decision: str
    reason: str
    prev_hash: str
    entry_hash: str


class HashChainedAuditLog:
    """Create-only hash-chained audit store with integrity verification."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    @staticmethod
    def _compute_hash(payload: dict[str, object]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def record(
        self,
        *,
        subject: str,
        tenant: str,
        tool: str,
        operation: str,
        decision: str,
        reason: str,
    ) -> AuditEntry:
        seq = len(self._entries) + 1
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        body = {
            "seq": seq,
            "timestamp_utc": ts,
            "subject": subject,
            "tenant": tenant,
            "tool": tool,
            "operation": operation,
            "decision": decision,
            "reason": reason,
            "prev_hash": prev_hash,
        }
        entry_hash = self._compute_hash(body)
        entry = AuditEntry(entry_hash=entry_hash, **body)
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        """Return True iff every entry's hash and prev_hash link is intact."""
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(self._entries, start=1):
            if entry.seq != idx or entry.prev_hash != expected_prev:
                return False
            data = asdict(entry)
            recorded_hash = data.pop("entry_hash")
            if self._compute_hash(data) != recorded_hash:
                return False
            expected_prev = recorded_hash
        return True
