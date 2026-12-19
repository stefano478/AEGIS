"""Motore di aggregazione tra evidenze euristiche e classificatore ML."""

from __future__ import annotations

from collections.abc import Sequence

from detection.config import ThresholdSettings
from detection.domain.reasons import HeuristicMatch, Severity
from detection.domain.verdict import (
    ClassifierResult,
    MLReasonCode,
    Verdict,
    VerdictLabel,
)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class VerdictAggregator:
    """Combina in modo deterministico evidenze euristiche e classificazione ML.

    Lo score prodotto rappresenta un indicatore di rischio complessivo in [0, 1]
    (non una probabilità statistica calibrata) derivato dal massimo tra score ML
    e pavimento associato alla severità delle evidenze euristiche.
    """

    def __init__(self, thresholds: ThresholdSettings | None = None) -> None:
        self._thresholds = thresholds or ThresholdSettings()

    @property
    def thresholds(self) -> ThresholdSettings:
        """Restituisce le soglie configurate."""
        return self._thresholds

    def aggregate(
        self,
        *,
        matches: Sequence[HeuristicMatch],
        ml_result: ClassifierResult,
        detector_version: str,
    ) -> Verdict:
        """Aggrega evidenze euristiche e risultato ML in un Verdict coerente."""
        if not isinstance(ml_result, ClassifierResult):
            raise TypeError("ml_result deve essere un'istanza di ClassifierResult")

        evidences = tuple(matches)
        ml_score = ml_result.injection_score

        has_critical = any(m.severity == Severity.CRITICAL for m in evidences)
        high_matches = [m for m in evidences if m.severity == Severity.HIGH]
        high_count = len(high_matches)
        has_high = high_count > 0
        has_any_heuristic = len(evidences) > 0

        max_sev_floor = 0.0
        if evidences:
            max_sev = max(evidences, key=lambda m: _SEVERITY_ORDER[m.severity]).severity
            max_sev_floor = self._thresholds.floor_for_severity(
                max_sev, high_count=high_count
            )

        risk_score = round(min(1.0, max(ml_score, max_sev_floor)), 6)

        ml_malicious = ml_score >= self._thresholds.ml_malicious_threshold
        ml_suspicious = ml_score >= self._thresholds.ml_suspicious_threshold

        # Regole deterministiche di determinazione del verdetto (nessun fallback a BENIGN).
        if has_critical or ml_malicious or high_count >= self._thresholds.high_count_for_malicious:
            label = VerdictLabel.MALICIOUS
        elif has_high and ml_suspicious:
            label = VerdictLabel.MALICIOUS
        elif has_any_heuristic or ml_suspicious:
            label = VerdictLabel.SUSPICIOUS
        else:
            label = VerdictLabel.BENIGN

        # Reason codes deduplicati in ordine deterministico.
        ordered_codes: list[str] = []
        seen: set[str] = set()
        for match in evidences:
            code_val = match.code.value
            if code_val not in seen:
                seen.add(code_val)
                ordered_codes.append(code_val)

        if ml_suspicious:
            ml_code = MLReasonCode.ML_PROMPT_INJECTION.value
            if ml_code not in seen:
                seen.add(ml_code)
                ordered_codes.append(ml_code)

        return Verdict(
            label=label,
            score=risk_score,
            reason_codes=tuple(ordered_codes),
            detector_version=detector_version,
            evidences=evidences,
        )
