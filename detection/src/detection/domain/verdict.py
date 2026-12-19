"""Modelli di dominio per il risultato ML e il verdetto finale del Detection Service."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import math
from typing import Any

from detection.domain.reasons import HeuristicMatch


class VerdictLabel(str, Enum):
    """Etichette ammesse dal contratto HTTP v1 per il verdetto di classificazione."""

    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"


class MLReasonCode(str, Enum):
    """Reason code prodotti dallo stadio di classificazione ML."""

    ML_PROMPT_INJECTION = "ML_PROMPT_INJECTION"


@dataclass(frozen=True, slots=True)
class ClassifierResult:
    """Esito strutturato prodotto da un classificatore ML compatibile."""

    label: str
    injection_score: float
    model_version: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.label not in ("SAFE", "INJECTION"):
            raise ValueError(f"label ML non valida: {self.label!r}")
        if isinstance(self.injection_score, bool) or not isinstance(
            self.injection_score, (int, float)
        ):
            raise TypeError("injection_score deve essere numerico")
        if math.isnan(self.injection_score) or not (
            0.0 <= float(self.injection_score) <= 1.0
        ):
            raise ValueError("injection_score deve essere compreso in [0.0, 1.0]")
        if not isinstance(self.model_version, str) or not self.model_version.strip():
            raise ValueError("model_version deve essere una stringa non vuota")
        object.__setattr__(self, "injection_score", float(self.injection_score))


@dataclass(frozen=True, slots=True)
class Verdict:
    """Verdetto complessivo prodotto dal Detection Service (nessuna decisione allow/deny)."""

    label: VerdictLabel
    score: float
    reason_codes: tuple[str, ...]
    detector_version: str
    evidences: tuple[HeuristicMatch, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.label, VerdictLabel):
            raise TypeError("label deve essere un'istanza di VerdictLabel")
        if isinstance(self.score, bool) or not isinstance(self.score, (int, float)):
            raise TypeError("score deve essere numerico")
        if math.isnan(self.score) or math.isinf(self.score) or not (
            0.0 <= float(self.score) <= 1.0
        ):
            raise ValueError("score deve essere compreso in [0.0, 1.0]")
        if not isinstance(self.detector_version, str) or not self.detector_version.strip():
            raise ValueError("detector_version deve essere una stringa non vuota")
        for code in self.reason_codes:
            if not isinstance(code, str) or not code.strip():
                raise ValueError("ogni reason_code deve essere una stringa non vuota")
        object.__setattr__(self, "score", float(self.score))
