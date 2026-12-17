"""Registro JSONL append-only con catena SHA-256 basata su RFC 8785."""

from .verifier import (
    AuditIntegrityError,
    VerificationIssue,
    VerificationResult,
    verify_archive,
)
from .writer import AuditUnavailableError, AuditWriteError, JSONLAuditWriter

__all__ = [
    "AuditIntegrityError",
    "AuditUnavailableError",
    "AuditWriteError",
    "JSONLAuditWriter",
    "VerificationIssue",
    "VerificationResult",
    "verify_archive",
]
