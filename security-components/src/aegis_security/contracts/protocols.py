"""Protocolli delle dipendenze iniettate nei componenti di sicurezza."""

from __future__ import annotations

from typing import Protocol

from .models import (
    AuditEvent,
    Descriptor,
    Fingerprint,
    PolicyInput,
    PolicyResult,
    QuarantineKey,
    QuarantineRequest,
)


class Fingerprinter(Protocol):
    """Definisce la porta per calcolare il fingerprint del descrittore."""

    def fingerprint(self, descriptor: Descriptor) -> Fingerprint:
        """Calcola e restituisce l'impronta del descrittore.

        Args:
            descriptor: Descrittore completo da fingerprintare.

        Returns:
            Fingerprint conforme al contratto condiviso.
        """
        ...


class PolicyClient(Protocol):
    """Definisce la porta verso il Policy Decision Point."""

    def decide(self, policy_input: PolicyInput) -> PolicyResult:
        """Valuta un input e restituisce il risultato del PDP.

        Args:
            policy_input: Contesto tipizzato da inviare alla policy.

        Returns:
            Decisione e metadati della policy.

        Raises:
            Eccezione applicativa: Se il PDP non fornisce un risultato valido.
        """
        ...


class AuditSink(Protocol):
    """Definisce la porta sincrona per registrare eventi durevoli."""

    def record(self, event: AuditEvent) -> None:
        """Registra l'evento o solleva un errore se la persistenza fallisce.

        Args:
            event: Evento da rendere durevole.

        Raises:
            Eccezione del sink: Se l'evento non è stato persistito integralmente.
        """
        ...


class QuarantineRepository(Protocol):
    """Definisce la porta per persistere e recuperare approvazioni."""

    def get_active(self, key: QuarantineKey) -> QuarantineRequest | None:
        """Restituisce l'approvazione attiva per la chiave esatta, se presente."""
        ...

    def create_pending(
        self, key: QuarantineKey, requested_by: str
    ) -> QuarantineRequest:
        """Crea o recupera in modo idempotente la richiesta della chiave esatta."""
        ...

    def activate(self, approval_id: str, activated_by: str) -> QuarantineRequest:
        """Transita la richiesta pending identificata allo stato attivo."""
        ...

    def get(self, approval_id: str) -> QuarantineRequest | None:
        """Recupera una richiesta per identificativo, se esiste."""
        ...


class Evaluator(Protocol):
    """Definisce il servizio di valutazione coordinata dei componenti."""

    def evaluate(self, descriptor: Descriptor, verdict: object):
        """Valuta un descrittore e restituisce l'esito dopo l'audit.

        Args:
            descriptor: Descrittore del tool da valutare.
            verdict: Classificazione prodotta dal rilevatore.

        Returns:
            Esito applicativo utilizzabile dopo la registrazione audit.

        Raises:
            Eccezione applicativa: Se una fase obbligatoria fallisce.
        """
        ...


class ApprovalService(Protocol):
    """Definisce il servizio applicativo di autorizzazione quarantena."""

    def authorize(self, approval_id: str, admin_id: str) -> QuarantineRequest:
        """Registra l'autorizzazione prima di attivare la richiesta."""
        ...
