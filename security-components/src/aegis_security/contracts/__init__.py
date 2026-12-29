"""Contratti condivisi e indipendenti dalle implementazioni AEGIS."""

from .models import (
    ApprovalContext,
    ApprovalStatus,
    AuditEventType,
    AuditEvent,
    Descriptor,
    Decision,
    EvaluationResult,
    Fingerprint,
    PolicyInput,
    PolicyResult,
    QuarantineKey,
    QuarantineRequest,
    Verdict,
    VerdictLabel,
)
from .protocols import AuditSink, Fingerprinter, PolicyClient, QuarantineRepository

__all__ = [
    "ApprovalContext", "ApprovalStatus", "AuditEvent", "AuditEventType", "AuditSink", "Decision",
    "Descriptor", "EvaluationResult", "Fingerprint", "Fingerprinter", "PolicyClient",
    "PolicyInput", "PolicyResult", "QuarantineKey", "QuarantineRepository",
    "QuarantineRequest", "Verdict", "VerdictLabel",
]
