"""Modelli di dominio condivisi, indipendenti da Gateway, MCP, OPA e SQLite."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any


class VerdictLabel(StrEnum):
    """Etichette di classificazione prodotte dal servizio di rilevamento."""
    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"


class Decision(StrEnum):
    """Esiti del PDP che determinano il trattamento del tool."""
    ALLOW = "ALLOW"
    QUARANTINE = "QUARANTINE"
    DENY = "DENY"


class ApprovalStatus(StrEnum):
    """Stati del contesto di approvazione della quarantena."""
    NONE = "none"
    PENDING = "pending"
    ACTIVE = "active"


class AuditEventType(StrEnum):
    """Tipologie stabili degli eventi registrabili nell'audit."""
    TOOL_DECISION = "tool.decision"
    QUARANTINE_APPROVAL_REQUESTED = "quarantine.approval_requested"
    QUARANTINE_APPROVAL_AUTHORIZED = "quarantine.approval_authorized"
    QUARANTINE_APPROVAL_ACTIVATED = "quarantine.approval_activated"


_FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _validate_json_value(value: Any, path: str = "value") -> None:
    """Rifiuta valori Python non rappresentabili fedelmente in JSON.

    Args:
        value: Valore da controllare ricorsivamente.
        path: Percorso riportato in caso di errore.

    Raises:
        ValueError: Se il valore contiene tipi non JSON o chiavi non testuali.
    """
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError(f"{path} must not contain NaN or infinity")
        return
    if type(value) is list:
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]")
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(f"{path} object keys must be strings")
            _validate_json_value(item, f"{path}.{key}")
        return
    raise ValueError(f"{path} contains unsupported JSON value {type(value).__name__}")


@dataclass(frozen=True, slots=True)
class Descriptor:
    """Descrittore completo del tool usato per fingerprint e valutazione."""
    server_id: str
    tool_id: str
    title: str
    description: str
    input_schema: Any
    output_schema: Any

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        for name in ("server_id", "tool_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        for name in ("title", "description"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be a string")
        _validate_json_value(self.input_schema, "input_schema")
        _validate_json_value(self.output_schema, "output_schema")


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """Impronta SHA-256 nel formato wire previsto dai contratti."""
    value: str

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if not isinstance(self.value, str) or not _FINGERPRINT_RE.fullmatch(self.value):
            raise ValueError("fingerprint must be sha256:<64 lowercase hexadecimal characters>")

    def __str__(self) -> str:
        """Restituisce la rappresentazione testuale dell'impronta."""
        return self.value


@dataclass(frozen=True, slots=True)
class Verdict:
    """Verdetto del rilevatore, distinto dalla decisione del PDP."""
    label: VerdictLabel
    score: float | None
    reason_codes: tuple[str, ...]
    detector_version: str | None

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if not isinstance(self.label, VerdictLabel):
            raise ValueError("label must be a VerdictLabel")
        if self.score is not None and (
            isinstance(self.score, bool)
            or not isinstance(self.score, (int, float))
            or not math.isfinite(self.score)
            or not 0.0 <= self.score <= 1.0
        ):
            raise ValueError("score must be finite and between 0 and 1, or None")
        if not isinstance(self.reason_codes, tuple) or any(
            not isinstance(code, str) or not code for code in self.reason_codes
        ):
            raise ValueError("reason_codes must be a tuple of non-empty strings")
        if self.detector_version is not None and not isinstance(self.detector_version, str):
            raise ValueError("detector_version must be a string or None")


@dataclass(frozen=True, slots=True)
class ApprovalContext:
    """Contesto di approvazione fidato passato alla policy OPA."""
    approved: bool
    status: ApprovalStatus
    approval_id: str | None = None

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if type(self.approved) is not bool:
            raise ValueError("approved must be a boolean")
        if not isinstance(self.status, ApprovalStatus):
            raise ValueError("status must be an ApprovalStatus")
        if self.approved:
            if self.status is not ApprovalStatus.ACTIVE or not self.approval_id:
                raise ValueError("approved context requires active status and an approval_id")
        elif self.status is ApprovalStatus.ACTIVE:
            raise ValueError("active status must be marked approved")
        if self.approval_id is not None and (
            not isinstance(self.approval_id, str) or not self.approval_id
        ):
            raise ValueError("approval_id must be a non-empty string or None")


@dataclass(frozen=True, slots=True)
class PolicyInput:
    """Input versionato consegnato al client del Policy Decision Point."""
    schema_version: int
    descriptor: Descriptor
    fingerprint: Fingerprint
    verdict: Verdict
    quarantine: ApprovalContext

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError("unsupported policy input schema_version")
        if not isinstance(self.descriptor, Descriptor):
            raise ValueError("descriptor must be a Descriptor")
        if not isinstance(self.fingerprint, Fingerprint):
            raise ValueError("fingerprint must be a Fingerprint")
        if not isinstance(self.verdict, Verdict):
            raise ValueError("verdict must be a Verdict")
        if not isinstance(self.quarantine, ApprovalContext):
            raise ValueError("quarantine must be an ApprovalContext")


@dataclass(frozen=True, slots=True)
class PolicyResult:
    """Decisione restituita da OPA con identità e versione della policy."""
    decision: Decision
    policy_id: str
    policy_version: str

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if not isinstance(self.decision, Decision):
            raise ValueError("decision must be a Decision")
        if (
            not isinstance(self.policy_id, str)
            or not self.policy_id
            or not isinstance(self.policy_version, str)
            or not self.policy_version
        ):
            raise ValueError("policy_id and policy_version are required")


@dataclass(frozen=True, slots=True)
class QuarantineKey:
    """Chiave esatta server, tool e fingerprint per la quarantena."""
    server_id: str
    tool_id: str
    fingerprint: Fingerprint

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if not self.server_id or not self.tool_id:
            raise ValueError("server_id and tool_id are required")


@dataclass(frozen=True, slots=True)
class QuarantineRequest:
    """Richiesta persistente di approvazione associata a una chiave esatta."""
    approval_id: str
    key: QuarantineKey
    status: ApprovalStatus
    requested_by: str
    requested_at: datetime

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if not self.approval_id or not self.requested_by:
            raise ValueError("approval_id and requested_by are required")
        if self.status not in (ApprovalStatus.PENDING, ApprovalStatus.ACTIVE):
            raise ValueError("a quarantine request must be pending or active")
        if self.requested_at.tzinfo is None or self.requested_at.utcoffset() is None:
            raise ValueError("requested_at must be timezone-aware")


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Evento applicativo da registrare sincronicamente nell'audit."""
    event_id: str
    timestamp: datetime
    event_type: AuditEventType
    actor_id: str
    server_id: str | None = None
    tool_id: str | None = None
    fingerprint: Fingerprint | None = None
    verdict: Verdict | None = None
    decision: Decision | None = None
    policy_id: str | None = None
    policy_version: str | None = None
    approval_id: str | None = None
    approval_status: ApprovalStatus | None = None
    error_code: str | None = None

    def __post_init__(self) -> None:
        """Valida i campi del modello e solleva ValueError in caso di incoerenza."""
        if not self.event_id or not isinstance(self.event_type, AuditEventType) or not self.actor_id:
            raise ValueError("event_id, event_type, and actor_id are required")
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """Esito applicativo utilizzabile dopo la registrazione audit."""
    fingerprint: Fingerprint
    verdict: Verdict
    policy_result: PolicyResult
    approval: QuarantineRequest | None
    audit_event_id: str
