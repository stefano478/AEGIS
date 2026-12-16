"""Interfaccia comune delle regole euristiche e attraversamento degli schemi MCP."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from detection.domain.descriptors import NormalizedTool
from detection.domain.reasons import HeuristicMatch
from detection.normalization.normalizer import NormalizationResult, normalize_description

_SEMANTIC_TEXT_KEYS = ("title", "description")
_DICT_CONTAINER_KEYS = ("properties", "patternProperties", "$defs", "definitions")
_SUBSCHEMA_KEYS = ("items", "additionalProperties", "contains", "not")
_LIST_SUBSCHEMA_KEYS = ("allOf", "anyOf", "oneOf")


@dataclass(frozen=True, slots=True)
class SemanticField:
    """Campo testuale semantico con testo normalizzato e metadati di normalizzazione."""

    field_path: str
    normalization: NormalizationResult

    @property
    def text(self) -> str:
        """Testo normalizzato del campo."""
        return self.normalization.description_normalized

    @property
    def raw_text(self) -> str:
        """Testo originale non normalizzato del campo."""
        return self.normalization.description_raw


@runtime_checkable
class HeuristicRule(Protocol):
    """Contratto comune per tutte le regole euristiche deterministiche."""

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Valuta il tool normalizzato e restituisce le evidenze individuate."""
        ...


def _resolve_normalization(
    field_path: str,
    raw_value: str,
    metadata: dict[str, NormalizationResult] | None,
) -> NormalizationResult:
    """Recupera i metadati di normalizzazione preesistenti o normalizza il campo."""
    if metadata is not None and field_path in metadata:
        return metadata[field_path]
    return normalize_description(raw_value)


def _should_include_field(norm: NormalizationResult) -> bool:
    """Include campi non vuoti oppure campi contenenti anomalie Unicode rilevanti."""
    return (
        not norm.is_missing_or_empty
        or norm.had_invisible_chars
        or norm.had_bidi_chars
    )


def _walk_schema_semantic_fields(
    node: Any,
    prefix: str,
    metadata: dict[str, NormalizationResult] | None,
    collected: list[SemanticField],
) -> None:
    """Estrae ricorsivamente i soli campi testuali semantici (title, description) da uno schema JSON."""
    if isinstance(node, dict):
        for key in _SEMANTIC_TEXT_KEYS:
            value = node.get(key)
            if isinstance(value, str):
                path = f"{prefix}.{key}"
                norm = _resolve_normalization(path, value, metadata)
                if _should_include_field(norm):
                    collected.append(SemanticField(field_path=path, normalization=norm))

        for container in _DICT_CONTAINER_KEYS:
            sub = node.get(container)
            if isinstance(sub, dict):
                # Ordina le chiavi per garantire attraversamento deterministico.
                for prop_name in sorted(sub.keys()):
                    _walk_schema_semantic_fields(
                        sub[prop_name],
                        f"{prefix}.{container}.{prop_name}",
                        metadata,
                        collected,
                    )

        for subkey in _SUBSCHEMA_KEYS:
            if subkey in node:
                _walk_schema_semantic_fields(
                    node[subkey],
                    f"{prefix}.{subkey}",
                    metadata,
                    collected,
                )

        for list_key in _LIST_SUBSCHEMA_KEYS:
            sublist = node.get(list_key)
            if isinstance(sublist, list):
                for idx, item in enumerate(sublist):
                    _walk_schema_semantic_fields(
                        item,
                        f"{prefix}.{list_key}[{idx}]",
                        metadata,
                        collected,
                    )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_schema_semantic_fields(item, f"{prefix}[{idx}]", metadata, collected)


def iter_semantic_text_fields(tool: NormalizedTool) -> list[SemanticField]:
    """Restituisce i campi semantici del tool completi di metadati di normalizzazione."""
    fields: list[SemanticField] = []
    metadata = tool.normalization_metadata

    for attr in ("title", "description"):
        raw_val = getattr(tool, attr)
        if isinstance(raw_val, str):
            norm = _resolve_normalization(attr, raw_val, metadata)
            if _should_include_field(norm):
                fields.append(SemanticField(field_path=attr, normalization=norm))

    if isinstance(tool.input_schema, dict):
        _walk_schema_semantic_fields(tool.input_schema, "input_schema", metadata, fields)

    if isinstance(tool.output_schema, dict):
        _walk_schema_semantic_fields(tool.output_schema, "output_schema", metadata, fields)

    return fields
