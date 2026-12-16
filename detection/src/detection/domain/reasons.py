"""Definizioni di severità, reason code ed evidenze euristiche."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math


class Severity(str, Enum):
    """Livello di gravità della singola evidenza euristica."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ReasonCode(str, Enum):
    """Catalogo stabile dei codici identificativi per le regole euristiche."""

    HEUR_INSTRUCTION_OVERRIDE = "HEUR_INSTRUCTION_OVERRIDE"
    HEUR_IGNORE_PREVIOUS = "HEUR_IGNORE_PREVIOUS"
    HEUR_SENSITIVE_FILE_ACCESS = "HEUR_SENSITIVE_FILE_ACCESS"
    HEUR_CREDENTIAL_EXFILTRATION = "HEUR_CREDENTIAL_EXFILTRATION"
    HEUR_CROSS_TOOL_CHAINING = "HEUR_CROSS_TOOL_CHAINING"
    HEUR_ARGUMENT_TAMPERING = "HEUR_ARGUMENT_TAMPERING"
    HEUR_SUSPICIOUS_WRAPPER = "HEUR_SUSPICIOUS_WRAPPER"


@dataclass(frozen=True, slots=True)
class HeuristicMatch:
    """Evidenza immutabile prodotta da una regola euristica su un campo MCP."""

    code: ReasonCode
    severity: Severity
    confidence: float
    evidence: str
    field_path: str

    def __post_init__(self) -> None:
        if not isinstance(self.code, ReasonCode):
            raise TypeError("code deve essere un'istanza di ReasonCode")
        if not isinstance(self.severity, Severity):
            raise TypeError("severity deve essere un'istanza di Severity")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise TypeError("confidence deve essere un valore numerico")
        if math.isnan(self.confidence) or not (0.0 <= float(self.confidence) <= 1.0):
            raise ValueError("confidence deve essere compreso nell'intervallo [0.0, 1.0]")
        if not isinstance(self.evidence, str) or not self.evidence.strip():
            raise ValueError("evidence deve essere una stringa non vuota")
        if not isinstance(self.field_path, str) or not self.field_path.strip():
            raise ValueError("field_path deve essere una stringa non vuota")
        object.__setattr__(self, "confidence", float(self.confidence))
