"""Coordinatore delle approvazioni con audit obbligatorio prima dell'attivazione."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from aegis_security.contracts import (
    ApprovalStatus,
    AuditEvent,
    AuditEventType,
    QuarantineRequest,
)
from aegis_security.contracts.protocols import AuditSink, QuarantineRepository

from .errors import (
    ApprovalActivationError,
    ApprovalAlreadyActiveError,
    ApprovalNotFoundError,
    AuditPersistenceError,
    PostActivationAuditError,
)


class ApprovalCoordinator:
    """Autorizza richieste pending: prima registra l'audit e poi attiva lo stato SQLite."""

    def __init__(self, repository: QuarantineRepository, audit: AuditSink):
        """Prepara il coordinatore con le dipendenze persistenti.

        Args:
            repository: Repository che applica la transizione SQLite.
            audit: Sink sincrono che persiste gli eventi obbligatori.

        Raises:
            ValueError: Se una dipendenza richiesta è assente.
        """
        if repository is None or audit is None:
            raise ValueError("approval coordinator dependencies must not be None")
        self._repository = repository
        self._audit = audit

    def authorize(self, approval_id: str, admin_id: str) -> QuarantineRequest:
        """Autorizza una richiesta pending rispettando l'ordine audit-SQLite.

        Args:
            approval_id: Identificativo della richiesta da autorizzare.
            admin_id: Attribuzione dell'amministratore che avvia l'azione.

        Returns:
            Richiesta dopo la transizione completata allo stato ACTIVE.

        Raises:
            ApprovalNotFoundError: Se la richiesta non esiste.
            ApprovalAlreadyActiveError: Se la richiesta è già attiva.
            AuditPersistenceError: Se fallisce l'audit prima dell'attivazione.
            ApprovalActivationError: Se SQLite non completa la transizione.
            PostActivationAuditError: Se fallisce l'audit successivo al commit.
        """
        if not isinstance(approval_id, str) or not approval_id:
            raise ValueError("approval_id must be a non-empty string")
        if not isinstance(admin_id, str) or not admin_id.strip():
            raise ValueError("admin_id must be a non-empty string")

        request = self._repository.get(approval_id)
        if request is None:
            raise ApprovalNotFoundError(f"approval {approval_id!r} does not exist")
        if request.status is ApprovalStatus.ACTIVE:
            raise ApprovalAlreadyActiveError(f"approval {approval_id!r} is already active")
        if request.status is not ApprovalStatus.PENDING:
            raise ApprovalNotFoundError(
                f"approval {approval_id!r} has unsupported state {request.status!r}"
            )

        authorized_event = AuditEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            event_type=AuditEventType.QUARANTINE_APPROVAL_AUTHORIZED,
            actor_id=admin_id,
            server_id=request.key.server_id,
            tool_id=request.key.tool_id,
            fingerprint=request.key.fingerprint,
            approval_id=request.approval_id,
            approval_status=ApprovalStatus.PENDING,
        )
        try:
            self._audit.record(authorized_event)
        except Exception as exc:
            raise AuditPersistenceError(
                f"authorization audit for approval {approval_id!r} failed; it was not activated",
                event_id=authorized_event.event_id,
                cause=exc,
            ) from exc

        try:
            active = self._repository.activate(approval_id, admin_id)
        except Exception as exc:
            # Un coordinatore concorrente potrebbe aver completato la transizione
            # dopo il primo lookup: restituisce lo stato commesso senza inventare
            # un secondo evento di attivazione.
            try:
                current = self._repository.get(approval_id)
            except Exception:
                current = None
            if current is not None and current.status is ApprovalStatus.ACTIVE:
                return current
            raise ApprovalActivationError(
                approval_id, authorized_event.event_id, exc
            ) from exc

        if active.status is not ApprovalStatus.ACTIVE:
            raise ApprovalActivationError(
                approval_id,
                authorized_event.event_id,
                RuntimeError("repository activation returned a non-active request"),
            )

        activated_event = AuditEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            event_type=AuditEventType.QUARANTINE_APPROVAL_ACTIVATED,
            actor_id=admin_id,
            server_id=active.key.server_id,
            tool_id=active.key.tool_id,
            fingerprint=active.key.fingerprint,
            approval_id=active.approval_id,
            approval_status=ApprovalStatus.ACTIVE,
        )
        try:
            self._audit.record(activated_event)
        except Exception as exc:
            # SQLite ha già eseguito il commit: non simulare un rollback né
            # riportare la richiesta a pending; occorre riconciliare l'audit.
            raise PostActivationAuditError(
                approval_id, activated_event.event_id, exc
            ) from exc
        return active

    def approve(self, approval_id: str, admin_id: str) -> QuarantineRequest:
        """Esegue l'approvazione amministrativa tramite ``authorize``.

        Args:
            approval_id: Identificativo della richiesta da approvare.
            admin_id: Attribuzione dell'amministratore.

        Returns:
            Richiesta dopo la transizione allo stato ACTIVE.

        Raises:
            ApplicationError: Se lookup, audit o attivazione non riescono.
        """
        return self.authorize(approval_id, admin_id)
