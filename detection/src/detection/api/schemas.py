"""Schemi Pydantic e validazione JSON rigorosa conformi a CONTRACT-v1.md."""

from __future__ import annotations

import json
import math
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator

from detection.domain.verdict import Verdict, VerdictLabel
from detection.pipeline.service import RawToolInput

JCS_MAX_SAFE_INT = (1 << 53) - 1  # 9007199254740991


class StrictJsonError(ValueError):
    """Errore sollevato quando il payload JSON viola i vincoli del contratto."""


def _reject_json_constant(token: str) -> Any:
    raise StrictJsonError(f"Costante JSON non ammessa: {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise StrictJsonError(f"Chiave JSON duplicata: {key!r}")
        obj[key] = value
    return obj


def _parse_safe_int(token: str) -> int:
    value = int(token)
    if abs(value) > JCS_MAX_SAFE_INT:
        raise StrictJsonError(
            f"Intero fuori dall'intervallo sicuro JCS (|n| <= 2^53 - 1): {value}"
        )
    return value


def _validate_no_surrogates_or_nonfinite(value: Any) -> None:
    if isinstance(value, str):
        for ch in value:
            code = ord(ch)
            if 0xD800 <= code <= 0xDFFF:
                raise StrictJsonError("Stringa contenente surrogato Unicode spaiato")
    elif isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise StrictJsonError("Numero float non finito (NaN/Infinity) non ammesso")
    elif isinstance(value, list):
        for item in value:
            _validate_no_surrogates_or_nonfinite(item)
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise StrictJsonError("Tutte le chiavi degli oggetti JSON devono essere stringhe")
            _validate_no_surrogates_or_nonfinite(k)
            _validate_no_surrogates_or_nonfinite(v)


def parse_strict_json(raw_bytes: bytes) -> dict[str, Any]:
    """Decodifica UTF-8 e JSON applicando tutti i vincoli JCS/CONTRACT-v1.md."""
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise StrictJsonError(f"Body non UTF-8 valido: {exc}") from exc

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_int=_parse_safe_int,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except StrictJsonError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictJsonError(f"JSON malformato: {exc}") from exc

    if not isinstance(parsed, dict):
        raise StrictJsonError("Il payload JSON deve essere un oggetto")

    _validate_no_surrogates_or_nonfinite(parsed)
    return parsed


class DescriptorDTO(BaseModel):
    """DTO HTTP del descrittore MCP (§2.1 di CONTRACT-v1.md)."""

    model_config = ConfigDict(extra="forbid")

    server_id: StrictStr = Field(..., min_length=1)
    tool_id: StrictStr = Field(..., min_length=1)
    title: StrictStr
    description: StrictStr
    input_schema: Any
    output_schema: Any

    @field_validator("server_id", "tool_id")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Il campo non può contenere solo spazi")
        return value

    def to_raw_input(self) -> RawToolInput:
        """Converte il DTO esterno verso l'input interno della pipeline."""
        return RawToolInput(
            server_id=self.server_id,
            tool_id=self.tool_id,
            title=self.title,
            description=self.description,
            input_schema=self.input_schema,
            output_schema=self.output_schema,
        )


class ClassifyRequestDTO(BaseModel):
    """Richiesta HTTP per POST /v1/classify (§3 di CONTRACT-v1.md)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: StrictInt
    descriptor: DescriptorDTO

    @field_validator("schema_version")
    @classmethod
    def _check_schema_version(cls, value: int) -> int:
        if value != 1:
            raise ValueError(f"schema_version non supportata: {value} (atteso 1)")
        return value


class VerdictDTO(BaseModel):
    """Rappresentazione HTTP del verdetto (§2.3 di CONTRACT-v1.md)."""

    label: VerdictLabel
    score: float
    reason_codes: list[str]
    detector_version: str

    @classmethod
    def from_domain(cls, verdict: Verdict) -> VerdictDTO:
        return cls(
            label=verdict.label,
            score=verdict.score,
            reason_codes=list(verdict.reason_codes),
            detector_version=verdict.detector_version,
        )


class ClassifyResponseDTO(BaseModel):
    """Risposta HTTP 200 per POST /v1/classify."""

    schema_version: int = 1
    verdict: VerdictDTO


class VersionResponseDTO(BaseModel):
    """Risposta proposta per GET /v1/version (§10.1 di CONTRACT-v1.md)."""

    detector_version: str


class ErrorResponseDTO(BaseModel):
    """Risposta di errore JSON conforme a CONTRACT-v1.md."""

    error_code: str
    message: str
