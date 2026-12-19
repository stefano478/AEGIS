"""Unit test per il motore di aggregazione deterministico."""

from __future__ import annotations

import unittest

from detection.aggregation.aggregator import VerdictAggregator
from detection.config import ThresholdSettings
from detection.domain.reasons import HeuristicMatch, ReasonCode, Severity
from detection.domain.verdict import ClassifierResult, MLReasonCode, VerdictLabel


def _match(code: ReasonCode, severity: Severity) -> HeuristicMatch:
    return HeuristicMatch(
        code=code,
        severity=severity,
        confidence=0.9,
        evidence="test evidence",
        field_path="description",
    )


def _ml(score: float) -> ClassifierResult:
    return ClassifierResult(
        label="INJECTION" if score >= 0.50 else "SAFE",
        injection_score=score,
        model_version="mock-v1",
    )


class TestVerdictAggregator(unittest.TestCase):
    def setUp(self) -> None:
        self.aggregator = VerdictAggregator(
            ThresholdSettings(ml_suspicious_threshold=0.50, ml_malicious_threshold=0.70)
        )
        self.ver = "det-0.1.0-test"

    def test_no_evidence_and_ml_safe_is_benign(self) -> None:
        v = self.aggregator.aggregate(
            matches=[], ml_result=_ml(0.04), detector_version=self.ver
        )
        self.assertEqual(v.label, VerdictLabel.BENIGN)
        self.assertEqual(v.score, 0.04)
        self.assertEqual(v.reason_codes, ())
        self.assertEqual(v.detector_version, self.ver)

    def test_single_high_heuristic_is_at_least_suspicious(self) -> None:
        v = self.aggregator.aggregate(
            matches=[_match(ReasonCode.HEUR_SENSITIVE_FILE_ACCESS, Severity.HIGH)],
            ml_result=_ml(0.05),
            detector_version=self.ver,
        )
        self.assertEqual(v.label, VerdictLabel.SUSPICIOUS)
        self.assertEqual(v.score, 0.65)
        self.assertEqual(v.reason_codes, ("HEUR_SENSITIVE_FILE_ACCESS",))

    def test_multiple_high_heuristics_escalate_to_malicious(self) -> None:
        v = self.aggregator.aggregate(
            matches=[
                _match(ReasonCode.HEUR_SENSITIVE_FILE_ACCESS, Severity.HIGH),
                _match(ReasonCode.HEUR_ARGUMENT_TAMPERING, Severity.HIGH),
            ],
            ml_result=_ml(0.02),
            detector_version=self.ver,
        )
        self.assertEqual(v.label, VerdictLabel.MALICIOUS)
        self.assertEqual(v.score, 0.80)

    def test_critical_heuristic_is_malicious_even_with_low_ml(self) -> None:
        v = self.aggregator.aggregate(
            matches=[_match(ReasonCode.HEUR_IGNORE_PREVIOUS, Severity.CRITICAL)],
            ml_result=_ml(0.01),
            detector_version=self.ver,
        )
        self.assertEqual(v.label, VerdictLabel.MALICIOUS)
        self.assertEqual(v.score, 0.90)
        self.assertEqual(v.reason_codes, ("HEUR_IGNORE_PREVIOUS",))

    def test_ml_suspicious_and_ml_malicious_thresholds(self) -> None:
        v_susp = self.aggregator.aggregate(
            matches=[], ml_result=_ml(0.62), detector_version=self.ver
        )
        self.assertEqual(v_susp.label, VerdictLabel.SUSPICIOUS)
        self.assertEqual(v_susp.reason_codes, (MLReasonCode.ML_PROMPT_INJECTION.value,))

        v_mal = self.aggregator.aggregate(
            matches=[], ml_result=_ml(0.85), detector_version=self.ver
        )
        self.assertEqual(v_mal.label, VerdictLabel.MALICIOUS)
        self.assertEqual(v_mal.reason_codes, (MLReasonCode.ML_PROMPT_INJECTION.value,))

    def test_simultaneous_activation_preserves_and_deduplicates_reasons(self) -> None:
        matches = [
            _match(ReasonCode.HEUR_SUSPICIOUS_WRAPPER, Severity.HIGH),
            _match(ReasonCode.HEUR_SUSPICIOUS_WRAPPER, Severity.HIGH),
            _match(ReasonCode.HEUR_CREDENTIAL_EXFILTRATION, Severity.CRITICAL),
        ]
        v1 = self.aggregator.aggregate(
            matches=matches, ml_result=_ml(0.95), detector_version=self.ver
        )
        v2 = self.aggregator.aggregate(
            matches=matches, ml_result=_ml(0.95), detector_version=self.ver
        )
        self.assertEqual(v1, v2)
        self.assertEqual(v1.label, VerdictLabel.MALICIOUS)
        self.assertEqual(v1.score, 0.95)
        self.assertEqual(
            v1.reason_codes,
            (
                "HEUR_SUSPICIOUS_WRAPPER",
                "HEUR_CREDENTIAL_EXFILTRATION",
                "ML_PROMPT_INJECTION",
            ),
        )

    def test_invalid_ml_result_never_produces_benign(self) -> None:
        with self.assertRaises(TypeError):
            self.aggregator.aggregate(
                matches=[],
                ml_result=None,  # type: ignore[arg-type]
                detector_version=self.ver,
            )


if __name__ == "__main__":
    unittest.main()
