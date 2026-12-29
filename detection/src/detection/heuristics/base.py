"""Interfaccia comune delle regole euristiche e attraversamento degli schemi MCP."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from detection.domain.descriptors import NormalizedTool
from detection.domain.reasons import HeuristicMatch
from detection.normalization.normalizer import NormalizationResult, normalize_description

_SEMANTIC_TEXT_KEYS = ("title", "description")
_SCHEMA_TEXT_VALUE_KEYS = ("default", "examples", "enum", "const")
_DICT_CONTAINER_KEYS = (
    "$defs",
    "dependencies",
    "definitions",
    "dependentSchemas",
    "patternProperties",
    "properties",
)
_SUBSCHEMA_KEYS = (
    "additionalProperties",
    "additionalItems",
    "contains",
    "contentSchema",
    "else",
    "if",
    "items",
    "not",
    "propertyNames",
    "then",
    "unevaluatedItems",
    "unevaluatedProperties",
)
_LIST_SUBSCHEMA_KEYS = ("allOf", "anyOf", "oneOf", "prefixItems")

MAX_SCHEMA_CONTEXT_CHARS = 8_192
_MAX_SCHEMA_CONTEXT_FIELDS = 32
_MAX_SCHEMA_CONTEXT_VALUE_CHARS = 512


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


def _append_text_value(
    value: Any,
    field_path: str,
    metadata: dict[str, NormalizationResult] | None,
    collected: list[SemanticField],
) -> None:
    """Estrae stringhe dai valori dello schema mantenendo il percorso esatto."""
    if isinstance(value, str):
        norm = _resolve_normalization(field_path, value, metadata)
        if _should_include_field(norm):
            collected.append(SemanticField(field_path=field_path, normalization=norm))
        return

    if isinstance(value, dict):
        for key in sorted(value):
            _append_text_value(value[key], f"{field_path}.{key}", metadata, collected)
        return

    if isinstance(value, list):
        for index, item in enumerate(value):
            _append_text_value(item, f"{field_path}[{index}]", metadata, collected)


def _walk_schema_semantic_fields(
    node: Any,
    prefix: str,
    metadata: dict[str, NormalizationResult] | None,
    collected: list[SemanticField],
) -> None:
    """Estrae testo semantico e valori testuali da uno schema JSON."""
    if isinstance(node, dict):
        for key in _SEMANTIC_TEXT_KEYS:
            value = node.get(key)
            if isinstance(value, str):
                path = f"{prefix}.{key}"
                norm = _resolve_normalization(path, value, metadata)
                if _should_include_field(norm):
                    collected.append(SemanticField(field_path=path, normalization=norm))

        for key in _SCHEMA_TEXT_VALUE_KEYS:
            if key in node:
                _append_text_value(node[key], f"{prefix}.{key}", metadata, collected)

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


def schema_context_for_classifier(tool: NormalizedTool) -> str:
    """Crea un contesto schema deterministico e limitato per il classificatore ML.

    Il contesto include percorsi e testo semantico degli schemi. Il limite viene
    applicato prima della tokenizzazione; il classifier ONNX usa sliding window,
    quindi gli input entro questo budget non vengono troncati dal modello.
    Le euristiche continuano comunque ad analizzare tutti i campi estratti.
    """
    fields = [
        field
        for field in iter_semantic_text_fields(tool)
        if field.field_path.startswith(("input_schema.", "output_schema."))
    ]
    fields.sort(key=lambda field: field.field_path)

    lines: list[str] = []
    remaining = MAX_SCHEMA_CONTEXT_CHARS
    marker = " …[truncated]… "
    for field in fields:
        prefix = ("\n" if lines else "") + f"{field.field_path}: "
        value_budget = min(_MAX_SCHEMA_CONTEXT_VALUE_CHARS, remaining - len(prefix))
        if value_budget <= 0:
            # Un percorso intero può non entrare, anche se il prossimo è più corto.
            continue

        value = field.raw_text
        if len(value) > value_budget:
            if value_budget >= len(marker) + 2:
                edge_budget = value_budget - len(marker)
                head_budget = edge_budget // 2
                tail_budget = edge_budget - head_budget
                value = value[:head_budget] + marker + value[-tail_budget:]
            else:
                value = value[:value_budget - 1] + "…"

        line = prefix + value
        lines.append(line)
        remaining -= len(line)
        if remaining == 0 or len(lines) == _MAX_SCHEMA_CONTEXT_FIELDS:
            break

    return "".join(lines)
