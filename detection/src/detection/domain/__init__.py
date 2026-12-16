"""Modelli di dominio del Detection Service."""

from detection.domain.descriptors import NormalizedTool
from detection.domain.reasons import HeuristicMatch, ReasonCode, Severity

__all__ = [
    "HeuristicMatch",
    "NormalizedTool",
    "ReasonCode",
    "Severity",
]
