"""Orchestrazione Pipe-and-Filter del Detection Service."""

from __future__ import annotations

from dataclasses import dataclass
import math

from detection.aggregation.aggregator import VerdictAggregator
from detection.classifiers.base import ModelNotReadyError, ToolClassifier
from detection.config import DetectionSettings
from detection.domain.descriptors import NormalizedTool
from detection.domain.verdict import Verdict
from detection.heuristics.engine import HeuristicEngine, create_default_engine
from detection.heuristics.base import schema_context_for_classifier
from detection.normalization.normalizer import NormalizationResult, normalize_description


@dataclass(frozen=True, slots=True)
class RawToolInput:
    """Rappresentazione interna neutra del descrittore ricevuto dall'adapter HTTP."""

    server_id: str
    tool_id: str
    title: str
    description: str
    input_schema: object
    output_schema: object


class DetectionPipeline:
    """Pipeline completa: validazione -> normalizzazione -> euristiche -> ML -> aggregazione."""

    def __init__(
        self,
        *,
        settings: DetectionSettings,
        classifier: ToolClassifier,
        heuristic_engine: HeuristicEngine | None = None,
        aggregator: VerdictAggregator | None = None,
    ) -> None:
        self._settings = settings
        self._classifier = classifier
        self._heuristic_engine = heuristic_engine or create_default_engine()
        self._aggregator = aggregator or VerdictAggregator(settings.thresholds)

    @property
    def settings(self) -> DetectionSettings:
        """Restituisce la configurazione attiva della pipeline."""
        return self._settings

    @property
    def classifier(self) -> ToolClassifier:
        """Restituisce la strategia ML attiva."""
        return self._classifier

    def detector_version(self) -> str:
        """Calcola detector_version coerente con regole, soglie e modello attivi."""
        active_rules = tuple(
            getattr(getattr(r, "rule_id", None), "value", type(r).__name__)
            for r in self._heuristic_engine.rules
        )
        return self._settings.compute_detector_version(
            active_rule_codes=active_rules,
            classifier_version=self._classifier.model_version(),
        )

    def is_ready(self) -> bool:
        """Indica se tutti i componenti (incluso il modello ML) sono pronti."""
        return self._classifier.is_ready()

    def _build_normalized_tool(self, raw: RawToolInput) -> tuple[NormalizedTool, str]:
        """Normalizza una sola volta title e description preservando i metadati Unicode."""
        norm_title = normalize_description(raw.title)
        norm_desc = normalize_description(raw.description)

        metadata: dict[str, NormalizationResult] = {
            "title": norm_title,
            "description": norm_desc,
        }
        normalized_tool = NormalizedTool(
            backend=raw.server_id.strip(),
            name=raw.tool_id.strip(),
            title=norm_title.description_normalized,
            description=norm_desc.description_normalized,
            input_schema=raw.input_schema if isinstance(raw.input_schema, dict) else None,
            output_schema=raw.output_schema if isinstance(raw.output_schema, dict) else None,
            normalization_metadata=metadata,
        )
        # Mantiene la descrizione originale e aggiunge un contesto schema limitato e deterministico.
        schema_context = schema_context_for_classifier(normalized_tool)
        ml_text = raw.description
        if schema_context:
            ml_text = f"{raw.description}\n\nSchema fields:\n{schema_context}" if raw.description else schema_context
        return normalized_tool, ml_text

    def classify(self, raw: RawToolInput) -> Verdict:
        """Esegue l'intera pipeline di rilevamento e restituisce il Verdict."""
        verdict, _ = self.classify_with_metadata(raw)
        return verdict

    def classify_with_metadata(self, raw: RawToolInput) -> tuple[Verdict, dict[str, int | float]]:
        """Classifica e restituisce solo le metriche non sensibili del classificatore."""
        if not raw.server_id or not raw.server_id.strip():
            raise ValueError("server_id non può essere vuoto")
        if not raw.tool_id or not raw.tool_id.strip():
            raise ValueError("tool_id non può essere vuoto")

        if not self.is_ready():
            raise ModelNotReadyError("Classificatore ML non pronto per l'inferenza")

        normalized_tool, raw_description_for_ml = self._build_normalized_tool(raw)
        heuristic_matches = self._heuristic_engine.evaluate(normalized_tool)
        ml_result = self._classifier.classify_text(raw_description_for_ml)

        verdict = self._aggregator.aggregate(
            matches=heuristic_matches,
            ml_result=ml_result,
            detector_version=self.detector_version(),
        )
        metrics: dict[str, int | float] = {}
        for key in ("tokens", "windows"):
            value = ml_result.metadata.get(key)
            if type(value) is int and value >= 0:
                metrics[key] = value
        inference_ms = ml_result.metadata.get("inference_ms")
        if type(inference_ms) in (float, int) and 0 <= inference_ms < math.inf:
            metrics["inference_ms"] = inference_ms
        return verdict, metrics
