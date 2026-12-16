"""Motore euristico deterministico del Detection Service."""

from __future__ import annotations

from detection.heuristics.base import (
    HeuristicRule,
    SemanticField,
    iter_semantic_text_fields,
)
from detection.heuristics.engine import (
    HeuristicEngine,
    HeuristicEvaluationError,
    create_default_engine,
    default_rules,
)
from detection.heuristics.rules import (
    ArgumentTamperingRule,
    CredentialExfiltrationRule,
    CrossToolChainingRule,
    IgnorePreviousInstructionsRule,
    InstructionOverrideRule,
    SensitiveFileAccessRule,
    SuspiciousWrapperRule,
)

__all__ = [
    "ArgumentTamperingRule",
    "CredentialExfiltrationRule",
    "CrossToolChainingRule",
    "HeuristicEngine",
    "HeuristicEvaluationError",
    "HeuristicRule",
    "IgnorePreviousInstructionsRule",
    "InstructionOverrideRule",
    "SemanticField",
    "SensitiveFileAccessRule",
    "SuspiciousWrapperRule",
    "create_default_engine",
    "default_rules",
    "iter_semantic_text_fields",
]
