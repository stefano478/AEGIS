"""Coordinamento applicativo di fingerprint, quarantena, OPA e audit."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Protocol

from aegis_security.contracts import (
    ApprovalContext,
    ApprovalStatus,
    AuditEvent,
    AuditEventType,
    Decision,
    Descriptor,
    EvaluationResult,
    Fingerprint,
    PolicyInput,
    PolicyResult,
    QuarantineKey,
    QuarantineRequest,
    Verdict,
)
from aegis_security.contracts.protocols import (
    AuditSink,
    Fingerprinter,
    PolicyClient,
    QuarantineRepository,
)
from aegis_security.policy.opa.client import POLICY_ID, POLICY_VERSION, PolicyEvaluationError

from .errors import AuditPersistenceError, EvaluationError


_ACTOR_ID = "aegis-security-components"


class QuarantineContextRepository(QuarantineRepository, Protocol):
    """Estende la porta del repository con il lookup esatto richiesto dalla valutazione."""

    def get_context(
        self, server_id: str, tool_id: str, fingerprint: Fingerprint
    ) -> ApprovalContext:
        """Legge il contesto associato esattamente a server, tool e impronta.

        Args:
            server_id: Identità del server MCP.
            tool_id: Identità del tool nel server.
            fingerprint: Impronta del descrittore corrente.

        Returns:
            Contesto di approvazione NONE, PENDING o ACTIVE.
        """
        ...


class EvaluatorService:
    """Valuta un descrittore tramite dipendenze iniettate e registra l'audit prima del risultato."""

    def __init__(
        self,
        fingerprinter: Fingerprinter,
        quarantine: QuarantineContextRepository,
        policy: PolicyClient,
        audit: AuditSink,
    ):
        """Valida e conserva i componenti iniettati per la valutazione.

        Args:
            fingerprinter: Componente che calcola il fingerprint RFC 8785.
            quarantine: Repository con lookup esatto e creazione idempotente.
            policy: Client del PDP OPA.
            audit: Sink sincrono per registrazioni obbligatorie.

        Raises:
            ValueError: Se una delle dipendenze è assente.
        """
        if any(dependency is None for dependency in (fingerprinter, quarantine, policy, audit)):
            raise ValueError("evaluator dependencies must not be None")
        self._fingerprinter = fingerprinter
        self._quarantine = quarantine
        self._policy = policy
        self._audit = audit

    def evaluate(self, descriptor: Descriptor, verdict: Verdict) -> EvaluationResult:
        """Valuta il tool e registra l'esito prima di renderlo disponibile.

        Args:
            descriptor: Descrittore completo da identificare e sottoporre a policy.
            verdict: Classificazione già prodotta dal servizio di rilevamento.

        Returns:
            Esito applicativo insieme a fingerprint, verdetto e riferimento audit.

        Raises:
            TypeError: Se gli argomenti non rispettano i contratti condivisi.
            EvaluationError: Se il fingerprint non può essere calcolato.
            AuditPersistenceError: Se un evento obbligatorio non viene persistito.
        """
        if not isinstance(descriptor, Descriptor):
            raise TypeError("descriptor must be a contracts.Descriptor")
        if not isinstance(verdict, Verdict):
            raise TypeError("verdict must be a contracts.Verdict")

        try:
            fingerprint = self._fingerprinter.fingerprint(descriptor)
            if not isinstance(fingerprint, Fingerprint):
                raise TypeError("fingerprinter returned a non-Fingerprint value")
        except Exception as exc:
            self._record_or_raise(
                self._event(
                    descriptor,
                    None,
                    verdict,
                    AuditEventType.TOOL_DECISION,
                    decision=Decision.DENY,
                    error_code="fingerprint_error",
                )
            )
            raise EvaluationError(
                f"descriptor fingerprinting failed: {exc}", error_code="fingerprint_error"
            ) from exc

        key = QuarantineKey(descriptor.server_id, descriptor.tool_id, fingerprint)
        try:
            context = self._quarantine.get_context(
                descriptor.server_id, descriptor.tool_id, fingerprint
            )
            if not isinstance(context, ApprovalContext):
                raise TypeError("quarantine repository returned an invalid approval context")
        except Exception as exc:
            return self._operational_deny(
                descriptor, fingerprint, verdict, "quarantine_lookup_error", exc
            )

        policy_result, decision_error_code = self._decide_or_deny(
            descriptor, fingerprint, verdict, context
        )
        if policy_result.decision is not Decision.QUARANTINE:
            approval = None
            if context.status is not ApprovalStatus.NONE:
                try:
                    approval = self._quarantine.get(context.approval_id)
                    if (
                        not isinstance(approval, QuarantineRequest)
                        or approval.key != key
                        or approval.status is not context.status
                        or approval.approval_id != context.approval_id
                    ):
                        raise ValueError("approval context does not match the stored exact-key request")
                except Exception as exc:
                    return self._operational_deny(
                        descriptor, fingerprint, verdict, "approval_context_error", exc
                    )
            event = self._event(
                descriptor,
                fingerprint,
                verdict,
                AuditEventType.TOOL_DECISION,
                decision=policy_result.decision,
                policy_id=policy_result.policy_id,
                policy_version=policy_result.policy_version,
                approval_id=context.approval_id,
                approval_status=context.status if context.status is not ApprovalStatus.NONE else None,
                error_code=decision_error_code,
            )
            self._record_or_raise(event)
            return EvaluationResult(fingerprint, verdict, policy_result, approval, event.event_id)

        try:
            approval = self._quarantine.create_pending(key, _ACTOR_ID)
            if not isinstance(approval, QuarantineRequest):
                raise TypeError("quarantine repository returned an invalid request")
        except Exception as exc:
            return self._operational_deny(
                descriptor, fingerprint, verdict, "quarantine_request_error", exc
            )

        # Se l'amministratore attiva la tupla esatta tra lookup e inserimento,
        # aggiorna il contesto fidato e richiede a OPA la decisione aggiornata.
        if approval.status is ApprovalStatus.ACTIVE:
            try:
                context = self._quarantine.get_context(
                    descriptor.server_id, descriptor.tool_id, fingerprint
                )
                if (
                    context.status is not ApprovalStatus.ACTIVE
                    or not context.approved
                    or context.approval_id != approval.approval_id
                ):
                    raise RuntimeError("active approval does not match the refreshed exact-key context")
                policy_result = self._policy.decide(
                    PolicyInput(1, descriptor, fingerprint, verdict, context)
                )
                if not isinstance(policy_result, PolicyResult):
                    raise TypeError("policy client returned an invalid PolicyResult")
            except Exception as exc:
                return self._operational_deny(
                    descriptor, fingerprint, verdict, "policy_evaluation_error", exc,
                    approval=approval,
                )
            if policy_result.decision is Decision.QUARANTINE:
                return self._operational_deny(
                    descriptor,
                    fingerprint,
                    verdict,
                    "policy_context_inconsistent",
                    RuntimeError("OPA returned QUARANTINE for an active exact approval"),
                    approval=approval,
                )
            event = self._event(
                descriptor,
                fingerprint,
                verdict,
                AuditEventType.TOOL_DECISION,
                decision=policy_result.decision,
                policy_id=policy_result.policy_id,
                policy_version=policy_result.policy_version,
                approval_id=approval.approval_id,
                approval_status=ApprovalStatus.ACTIVE,
            )
            self._record_or_raise(event)
            return EvaluationResult(fingerprint, verdict, policy_result, approval, event.event_id)

        event = self._event(
            descriptor,
            fingerprint,
            verdict,
            AuditEventType.QUARANTINE_APPROVAL_REQUESTED,
            decision=Decision.QUARANTINE,
            policy_id=policy_result.policy_id,
            policy_version=policy_result.policy_version,
            approval_id=approval.approval_id,
            approval_status=ApprovalStatus.PENDING,
        )
        self._record_or_raise(event)
        return EvaluationResult(fingerprint, verdict, policy_result, approval, event.event_id)

    def _decide_or_deny(
        self,
        descriptor: Descriptor,
        fingerprint: Fingerprint,
        verdict: Verdict,
        context: ApprovalContext,
    ) -> tuple[PolicyResult, str | None]:
        """Interroga il PDP e trasforma gli errori operativi in un esito DENY fail-closed."""
        try:
            policy_result = self._policy.decide(PolicyInput(1, descriptor, fingerprint, verdict, context))
            if not isinstance(policy_result, PolicyResult):
                raise TypeError("policy client returned an invalid PolicyResult")
            return policy_result, None
        except PolicyEvaluationError:
            # Un guasto operativo del PDP chiude su DENY come stabilito; non si
            # replica qui la matrice di decisione basata sul verdetto.
            return self._fallback_deny(), "policy_evaluation_error"
        except Exception:
            return self._fallback_deny(), "policy_client_error"

    def _operational_deny(
        self,
        descriptor: Descriptor,
        fingerprint: Fingerprint,
        verdict: Verdict,
        error_code: str,
        cause: Exception,
        *,
        approval: QuarantineRequest | None = None,
    ) -> EvaluationResult:
        """Registra il rifiuto operativo prima di restituire un risultato non autorizzabile."""
        result = self._fallback_deny()
        event = self._event(
            descriptor,
            fingerprint,
            verdict,
            AuditEventType.TOOL_DECISION,
            decision=Decision.DENY,
            policy_id=result.policy_id,
            policy_version=result.policy_version,
            approval_id=approval.approval_id if approval else None,
            approval_status=approval.status if approval else None,
            error_code=error_code,
        )
        self._record_or_raise(event)
        return EvaluationResult(fingerprint, verdict, result, approval, event.event_id)

    @staticmethod
    def _fallback_deny() -> PolicyResult:
        """Costruisce il risultato DENY usato per gli errori operativi del PDP."""
        return PolicyResult(Decision.DENY, POLICY_ID, POLICY_VERSION)

    def _record_or_raise(self, event: AuditEvent) -> None:
        """Registra l’evento obbligatorio e solleva un errore esplicito se la persistenza fallisce."""
        try:
            self._audit.record(event)
        except Exception as exc:
            raise AuditPersistenceError(
                f"required audit event {event.event_id!r} was not durably recorded: {exc}",
                event_id=event.event_id,
                cause=exc,
            ) from exc

    @staticmethod
    def _event(
        descriptor: Descriptor,
        fingerprint: Fingerprint | None,
        verdict: Verdict,
        event_type: AuditEventType,
        *,
        decision: Decision,
        policy_id: str | None = None,
        policy_version: str | None = None,
        approval_id: str | None = None,
        approval_status: ApprovalStatus | None = None,
        error_code: str | None = None,
    ) -> AuditEvent:
        """Costruisce un evento audit UTC con i riferimenti della valutazione."""
        return AuditEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            event_type=event_type,
            actor_id=_ACTOR_ID,
            server_id=descriptor.server_id,
            tool_id=descriptor.tool_id,
            fingerprint=fingerprint,
            verdict=verdict,
            decision=decision,
            policy_id=policy_id,
            policy_version=policy_version,
            approval_id=approval_id,
            approval_status=approval_status,
            error_code=error_code,
        )
