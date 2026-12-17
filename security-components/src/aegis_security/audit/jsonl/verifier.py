"""Verifica integrale dell'archivio della catena audit AEGIS in formato JSONL v1."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import rfc8785

from .locking import archive_lock


FORMAT_VERSION = 1
GENESIS_HASH = "0" * 64
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_RECORD_KEYS = {"format_version", "sequence", "previous_hash", "event", "event_hash"}


@dataclass(frozen=True, slots=True)
class VerificationIssue:
    """Descrive una singola anomalia rilevata durante la verifica dell’archivio."""
    code: str
    line: int | None
    message: str


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Riassume validità, progressione e testa verificata della catena audit."""
    valid: bool
    records_verified: int
    last_sequence: int
    last_hash: str
    issue: VerificationIssue | None = None


class AuditIntegrityError(Exception):
    """Sollevata quando si tenta di aprire un writer su un archivio corrotto o non supportato."""

    def __init__(self, result: VerificationResult):
        """Conserva l’esito di verifica e prepara un messaggio diagnostico."""
        self.result = result
        if result.issue is None:
            message = "audit archive failed integrity verification"
        else:
            message = (
                f"audit archive invalid ({result.issue.code})"
                f" at line {result.issue.line}: {result.issue.message}"
            )
        super().__init__(message)


class _DuplicateKeyError(ValueError):
    """Segnala chiavi JSON duplicate durante la decodifica di un record."""
    pass


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Costruisce un oggetto JSON rifiutando le chiavi duplicate."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _canonical_bytes(document: Any) -> bytes:
    """Restituisce i byte JCS di un documento JSON."""
    return rfc8785.dumps(document)


def _verify_unlocked(path: Path) -> VerificationResult:
    """Verifica l’intero archivio senza acquisire autonomamente il lock."""
    if not path.exists():
        return VerificationResult(True, 0, 0, GENESIS_HASH)

    records = 0
    previous_hash = GENESIS_HASH
    try:
        with path.open("rb") as archive:
            for line_number, raw_line in enumerate(archive, start=1):
                if not raw_line.endswith(b"\n"):
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("incomplete_line", line_number, "record is missing its final newline"),
                    )
                encoded = raw_line[:-1]
                if not encoded:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("empty_line", line_number, "blank lines are not valid records"),
                    )
                try:
                    record = json.loads(
                        encoded.decode("utf-8"), object_pairs_hook=_object_without_duplicate_keys
                    )
                except (UnicodeDecodeError, json.JSONDecodeError, _DuplicateKeyError) as exc:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("malformed_json", line_number, str(exc)),
                    )
                if not isinstance(record, dict) or set(record) != _RECORD_KEYS:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("invalid_record_shape", line_number, "record keys do not match format v1"),
                    )

                version = record["format_version"]
                if type(version) is not int or version != FORMAT_VERSION:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("unsupported_version", line_number, f"unsupported format version {version!r}"),
                    )
                sequence = record["sequence"]
                expected_sequence = records + 1
                if type(sequence) is not int or sequence != expected_sequence:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue(
                            "invalid_sequence",
                            line_number,
                            f"expected sequence {expected_sequence}, received {sequence!r}",
                        ),
                    )
                if not isinstance(record["previous_hash"], str) or not _HASH_RE.fullmatch(record["previous_hash"]):
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("invalid_previous_hash", line_number, "previous_hash must be 64 lowercase hex characters"),
                    )
                if record["previous_hash"] != previous_hash:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("chain_mismatch", line_number, "previous_hash does not match the prior event_hash"),
                    )
                if not isinstance(record["event"], dict):
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("invalid_event", line_number, "event must be a JSON object"),
                    )
                event_hash = record["event_hash"]
                if not isinstance(event_hash, str) or not _HASH_RE.fullmatch(event_hash):
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("invalid_event_hash", line_number, "event_hash must be 64 lowercase hex characters"),
                    )

                digest_input = {key: record[key] for key in ("format_version", "sequence", "previous_hash", "event")}
                try:
                    expected_hash = hashlib.sha256(_canonical_bytes(digest_input)).hexdigest()
                    canonical_record = _canonical_bytes(record) + b"\n"
                except (rfc8785.CanonicalizationError, TypeError, ValueError, OverflowError) as exc:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("invalid_jcs_value", line_number, str(exc)),
                    )
                if event_hash != expected_hash:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("hash_mismatch", line_number, "event_hash does not match the record content"),
                    )
                if raw_line != canonical_record:
                    return VerificationResult(
                        False,
                        records,
                        records,
                        previous_hash,
                        VerificationIssue("noncanonical_record", line_number, "record line is not RFC 8785 canonical JSON"),
                    )
                records += 1
                previous_hash = event_hash
    except OSError as exc:
        return VerificationResult(
            False,
            records,
            records,
            previous_hash,
            VerificationIssue("io_error", None, str(exc)),
        )

    return VerificationResult(True, records, records, previous_hash)


def verify_archive(path: str | Path) -> VerificationResult:
    """Verifica integralmente l'archivio sotto lock condiviso con i writer.

    Args:
        path: Percorso dell'archivio JSONL da verificare.

    Returns:
        Risultato strutturato; errori di lettura o lock rendono l'archivio invalido.
    """
    archive_path = Path(path).expanduser().resolve()
    try:
        with archive_lock(archive_path):
            return _verify_unlocked(archive_path)
    except OSError as exc:
        return VerificationResult(
            False,
            0,
            0,
            GENESIS_HASH,
            VerificationIssue("lock_error", None, str(exc)),
        )
