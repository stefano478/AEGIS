"""Rappresentazione tipizzata del descrittore MCP normalizzato."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from detection.normalization.normalizer import NormalizationResult


@dataclass(frozen=True, slots=True)
class NormalizedTool:
    """Descrittore di un tool MCP normalizzato, indipendente dal livello HTTP."""

    backend: str | None = None
    name: str | None = None
    title: str | None = None
    description: str | None = None
    input_schema: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    normalization_metadata: dict[str, NormalizationResult] | None = None
