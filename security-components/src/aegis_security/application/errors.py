"""Errori espliciti del livello applicativo ed esiti fail-closed."""

from __future__ import annotations

from aegis_security.contracts import Decision


class ApplicationError(RuntimeError):
    """Errore base del livello applicativo."""


class EvaluationError(ApplicationError):
    """Valutazione fallita: il chiamante deve trattare l'esito come DENY."""

    decision = Decision.DENY

    def __init__(self, message: str, *, error_code: str):
        """Inizializza il rifiuto applicativo con un codice diagnostico.

        Args:
            message: Descrizione dell'errore.
            error_code: Codice stabile utile per audit e gestione operativa.
        """
        self.error_code = error_code
        super().__init__(message)


class AuditPersistenceError(ApplicationError):
    """Evento audit obbligatorio non persistito: nessun risultato è utilizzabile."""

    def __init__(self, message: str, *, event_id: str, cause: Exception):
        """Conserva l'evento non persistito e l'errore originale.

        Args:
            message: Descrizione dell'errore audit.
            event_id: Identificativo dell'evento che non è stato registrato.
            cause: Eccezione sollevata dal sink di audit.
        """
        self.event_id = event_id
        self.cause = cause
        super().__init__(message)


class ApprovalNotFoundError(ApplicationError):
    """La richiesta di approvazione della quarantena non esiste."""


class ApprovalAlreadyActiveError(ApplicationError):
    """Un'approvazione già attiva non può essere attivata nuovamente."""


class ApprovalActivationError(ApplicationError):
    """Attivazione non completata dopo la registrazione dell'autorizzazione."""

    def __init__(self, approval_id: str, authorization_event_id: str, cause: Exception):
        """Descrive l'attivazione non completata dopo l'audit autorizzativo.

        Args:
            approval_id: Richiesta rimasta pending.
            authorization_event_id: Evento autorizzativo già persistito.
            cause: Errore restituito dal repository.
        """
        self.approval_id = approval_id
        self.authorization_event_id = authorization_event_id
        self.cause = cause
        super().__init__(
            f"approval {approval_id!r} remains pending after audited authorization: {cause}"
        )


class PostActivationAuditError(ApplicationError):
    """SQLite ha commesso l'attivazione, ma è fallita la successiva registrazione audit."""

    def __init__(self, approval_id: str, activation_event_id: str, cause: Exception):
        """Descrive il fallimento audit successivo a un'attivazione commessa.

        Args:
            approval_id: Richiesta che resta attiva nel database.
            activation_event_id: Evento di attivazione non persistito.
            cause: Eccezione sollevata dal sink di audit.
        """
        self.approval_id = approval_id
        self.activation_event_id = activation_event_id
        self.cause = cause
        super().__init__(
            f"approval {approval_id!r} is active, but activation audit failed: {cause}"
        )
