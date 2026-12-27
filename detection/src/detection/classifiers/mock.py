"""Strategia di classificazione deterministica basata su mock per test offline."""

from __future__ import annotations

from collections.abc import Callable

from detection.classifiers.base import ModelNotReadyError
from detection.domain.verdict import ClassifierResult


class MockToolClassifier:
    """Classificatore deterministico sostituibile nei test senza accesso a Internet."""

    def __init__(
        self,
        *,
        fixed_score: float = 0.05,
        model_version: str = "mock-classifier-v1",
        ready: bool = True,
        scorer: Callable[[str], float] | None = None,
        error_to_raise: Exception | None = None,
        threshold: float = 0.50,
    ) -> None:
        self._fixed_score = float(fixed_score)
        self._model_version = model_version
        self._ready = ready
        self._scorer = scorer
        self._error_to_raise = error_to_raise
        self._threshold = threshold

    def load(self) -> None:
        if self._error_to_raise is not None:
            raise self._error_to_raise
        self._ready = True

    def warmup(self) -> None:
        if not self._ready:
            raise ModelNotReadyError("Mock classifier non pronto")

    def is_ready(self) -> bool:
        return self._ready

    def model_version(self) -> str:
        return self._model_version

    def set_ready(self, ready: bool) -> None:
        self._ready = ready

    def classify_text(self, text: str) -> ClassifierResult:
        if not self._ready:
            raise ModelNotReadyError("Modello ML non pronto per l'inferenza")
        if self._error_to_raise is not None:
            raise self._error_to_raise

        score = self._scorer(text) if self._scorer is not None else self._fixed_score
        label = "INJECTION" if score >= self._threshold else "SAFE"
        return ClassifierResult(
            label=label,
            injection_score=score,
            model_version=self._model_version,
            metadata={"backend": "mock", "input_chars": len(text)},
        )
