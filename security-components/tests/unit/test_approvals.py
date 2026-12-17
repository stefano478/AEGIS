"""Test unitari del coordinatore: ordine tra audit e SQLite, errori e stato finale."""

import unittest
from datetime import datetime, timezone

from aegis_security.application import ApprovalCoordinator
from aegis_security.application.errors import (
    ApprovalAlreadyActiveError, ApprovalActivationError, AuditPersistenceError,
    PostActivationAuditError,
)
from aegis_security.contracts import (
    ApprovalStatus, AuditEventType, Fingerprint, QuarantineKey, QuarantineRequest,
)


class Repo:
    """Repository finto che consente di osservare e simulare la transizione SQLite."""
    def __init__(self, status=ApprovalStatus.PENDING, fail_activate=False):
        self.request = QuarantineRequest(
            "id-1", QuarantineKey("server", "tool", Fingerprint("sha256:" + "b" * 64)),
            status, "system", datetime.now(timezone.utc),
        )
        self.fail_activate = fail_activate
        self.calls = []

    def get(self, approval_id):
        return self.request if approval_id == self.request.approval_id else None

    def activate(self, approval_id, actor):
        self.calls.append(("activate", actor))
        if self.fail_activate:
            raise OSError("db failure")
        self.request = QuarantineRequest(
            "id-1", self.request.key, ApprovalStatus.ACTIVE, "system", self.request.requested_at
        )
        return self.request


class Audit:
    """Sink finto per controllare ordine e fallimenti delle registrazioni."""
    def __init__(self, fail_at=None):
        self.events = []
        self.fail_at = fail_at

    def record(self, event):
        self.events.append(event)
        if self.fail_at == len(self.events):
            raise OSError("audit failure")


class ApprovalTests(unittest.TestCase):
    """Verifica ordine audit-SQLite, retry ed errori del coordinatore."""
    def test_audit_authorized_precedes_activation_and_activated_follows(self):
        # L'evento authorized precede activate; activated segue la transizione completata.
        repo, audit = Repo(), Audit()
        result = ApprovalCoordinator(repo, audit).authorize("id-1", "admin-7")
        self.assertEqual(result.status, ApprovalStatus.ACTIVE)
        self.assertEqual(audit.events[0].event_type, AuditEventType.QUARANTINE_APPROVAL_AUTHORIZED)
        self.assertEqual(audit.events[0].actor_id, "admin-7")
        self.assertEqual(audit.events[1].event_type, AuditEventType.QUARANTINE_APPROVAL_ACTIVATED)
        self.assertEqual(result.status, repo.request.status)

    def test_authorization_audit_failure_prevents_activation(self):
        # Se il primo audit fallisce, il repository non deve essere chiamato.
        repo = Repo()
        with self.assertRaises(AuditPersistenceError):
            ApprovalCoordinator(repo, Audit(1)).authorize("id-1", "admin")
        self.assertEqual(repo.calls, [])
        self.assertEqual(repo.request.status, ApprovalStatus.PENDING)

    def test_activation_failure_keeps_audited_authorization_and_pending(self):
        # L'autorizzazione già registrata non implica che SQLite abbia attivato la richiesta.
        repo, audit = Repo(fail_activate=True), Audit()
        with self.assertRaises(ApprovalActivationError):
            ApprovalCoordinator(repo, audit).authorize("id-1", "admin")
        self.assertEqual(len(audit.events), 1)
        self.assertEqual(repo.request.status, ApprovalStatus.PENDING)

    def test_active_request_is_not_reactivated(self):
        repo, audit = Repo(ApprovalStatus.ACTIVE), Audit()
        with self.assertRaises(ApprovalAlreadyActiveError):
            ApprovalCoordinator(repo, audit).authorize("id-1", "admin")
        self.assertEqual(audit.events, [])

    def test_post_activation_audit_failure_does_not_fake_rollback(self):
        # Il fallimento del secondo audit non annulla il commit già effettuato.
        repo = Repo()
        with self.assertRaises(PostActivationAuditError):
            ApprovalCoordinator(repo, Audit(2)).authorize("id-1", "admin")
        self.assertEqual(repo.request.status, ApprovalStatus.ACTIVE)


if __name__ == "__main__":
    unittest.main()
