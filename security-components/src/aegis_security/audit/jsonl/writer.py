"""Writer sincrono e durevole della catena hash JSONL di AEGIS."""

from __future__ import annotations

import hashlib
import os
import threading
from datetime import timezone
from pathlib import Path
from typing import Any

import rfc8785

from aegis_security.contracts import AuditEvent, AuditSink

from .locking import archive_lock
from .verifier import (
    FORMAT_VERSION,
    GENESIS_HASH,
    AuditIntegrityError,
    _verify_unlocked,
)


class AuditWriteError(Exception):
    """Un evento non è serializzabile o non è stato accodato in modo durevole."""


class AuditUnavailableError(AuditWriteError):
    """Il writer non è più utilizzabile e richiede riapertura e nuova verifica integrale."""


def _timestamp(value) -> str:
    """Converte un timestamp aware in UTC con il suffisso ISO 8601 Z."""
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _fsync_parent_directory(path: Path) -> None:
    """Rende durevole la voce di directory del nuovo archivio sui filesystem POSIX."""
    directory_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _event_document(event: AuditEvent) -> dict[str, Any]:
    """Converte AuditEvent nel documento JSON serializzabile nell’archivio."""
    if not isinstance(event, AuditEvent):
        raise TypeError("event must be a contracts.AuditEvent")
    verdict = None
    if event.verdict is not None:
        verdict = {
            "label": event.verdict.label.value,
            "score": event.verdict.score,
            "reason_codes": list(event.verdict.reason_codes),
            "detector_version": event.verdict.detector_version,
        }
    quarantine = None
    if event.approval_id is not None or event.approval_status is not None:
        quarantine = {
            "approval_id": event.approval_id,
            "status": event.approval_status.value if event.approval_status is not None else None,
        }
    return {
        "event_id": event.event_id,
        "timestamp": _timestamp(event.timestamp),
        "event_type": event.event_type.value,
        "actor_id": event.actor_id,
        "server_id": event.server_id,
        "tool_id": event.tool_id,
        "fingerprint": str(event.fingerprint) if event.fingerprint is not None else None,
        "verdict": verdict,
        "decision": event.decision.value if event.decision is not None else None,
        "policy_id": event.policy_id,
        "policy_version": event.policy_version,
        "quarantine": quarantine,
        "error_code": event.error_code,
    }


class JSONLAuditWriter(AuditSink):
    """Sink di audit sincronizzato e append-only che implementa la porta AuditSink."""

    def __init__(self, path: str | Path):
        """Apre un writer e verifica integralmente l'archivio esistente.

        Args:
            path: Percorso del file JSONL da usare come archivio.

        Raises:
            AuditIntegrityError: Se l'archivio esistente non supera la verifica.
            OSError: Se non è possibile acquisire il lock o leggere il file.
        """
        self._path = Path(path).expanduser().resolve()
        self._state_lock = threading.RLock()
        self._unusable = False
        self._failure: BaseException | None = None
        try:
            with archive_lock(self._path):
                result = _verify_unlocked(self._path)
                if not result.valid:
                    raise AuditIntegrityError(result)
        except AuditIntegrityError:
            self._unusable = True
            raise

    @property
    def path(self) -> Path:
        """Restituisce il percorso assoluto dell'archivio."""
        return self._path

    def record(self, event: AuditEvent) -> None:
        """Accoda e sincronizza durevolmente un evento nella catena.

        Args:
            event: Evento contrattuale da serializzare e registrare.

        Raises:
            AuditWriteError: Se l'evento non è serializzabile o la scrittura fallisce.
            AuditUnavailableError: Se un errore precedente ha reso inutilizzabile il writer.
            AuditIntegrityError: Se l'archivio risulta alterato durante la verifica.
        """
        with self._state_lock:
            if self._unusable:
                raise AuditUnavailableError("audit writer is unusable; reopen it after full archive verification") from self._failure

            # Un evento non serializzabile viene rifiutato prima di toccare il
            # file: l'archivio resta integro e il writer può essere riutilizzato.
            try:
                event_doc = _event_document(event)
                rfc8785.dumps(event_doc)
            except (rfc8785.CanonicalizationError, TypeError, ValueError, OverflowError) as exc:
                raise AuditWriteError(f"event cannot be represented as RFC 8785 JSON: {exc}") from exc

            try:
                with archive_lock(self._path):
                    # Anche le istanze già aperte rileggono e verificano la testa
                    # sotto entrambi i lock, evitando sequenze assegnate in cache.
                    result = _verify_unlocked(self._path)
                    if not result.valid:
                        raise AuditIntegrityError(result)

                    sequence = result.last_sequence + 1
                    record_without_hash = {
                        "format_version": FORMAT_VERSION,
                        "sequence": sequence,
                        "previous_hash": result.last_hash if result.records_verified else GENESIS_HASH,
                        "event": event_doc,
                    }
                    event_hash = hashlib.sha256(rfc8785.dumps(record_without_hash)).hexdigest()
                    record = {**record_without_hash, "event_hash": event_hash}
                    line = rfc8785.dumps(record) + b"\n"
                    archive_existed = self._path.exists()

                    with self._path.open("ab") as archive:
                        written = archive.write(line)
                        if written != len(line):
                            raise OSError(f"short append: wrote {written} of {len(line)} bytes")
                        archive.flush()
                        os.fsync(archive.fileno())
                    if not archive_existed:
                        _fsync_parent_directory(self._path)
            except AuditIntegrityError as exc:
                self._poison(exc)
                raise
            except Exception as exc:
                self._poison(exc)
                raise AuditWriteError(f"audit append failed; writer is now unusable: {exc}") from exc

    def _poison(self, cause: BaseException) -> None:
        """Segna il writer come inutilizzabile dopo un errore di scrittura o integrità."""
        self._unusable = True
        self._failure = cause
