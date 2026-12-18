"""Test unitari dell’Evaluator: fingerprint esatto, contesto, fallback DENY e audit obbligatorio."""

import unittest
from datetime import datetime, timezone

from aegis_security.application import EvaluatorService
from aegis_security.application.errors import AuditPersistenceError
from aegis_security.contracts import (
    ApprovalContext, ApprovalStatus, AuditEventType, Decision, Descriptor,
    Fingerprint, PolicyResult, QuarantineKey, QuarantineRequest, Verdict,
    VerdictLabel,
)


class Fingerprinter:
    """Finto fingerprinter che restituisce un valore noto nei test."""
    def fingerprint(self, descriptor):
        return Fingerprint("sha256:" + "a" * 64)


class Repository:
    """Repository finto che controlla contesto, errori e richieste create."""
    def __init__(self, context=None, fail=False, approval_override=None):
        self.context = context or ApprovalContext(False, ApprovalStatus.NONE)
        self.fail = fail
        self.lookups = []
        self.created = []
        self.approvals = {}
        self.approval_override = approval_override

    def get_context(self, server_id, tool_id, fingerprint):
        self.lookups.append((server_id, tool_id, fingerprint))
        if self.fail:
            raise OSError("db down")
        return self.context

    def create_pending(self, key, requested_by):
        self.created.append((key, requested_by))
        request = QuarantineRequest("approval-1", key, ApprovalStatus.PENDING, requested_by, datetime.now(timezone.utc))
        self.approvals[request.approval_id] = request
        return request

    def get(self, approval_id):
        if self.approval_override is not None:
            return self.approval_override
        return self.approvals.get(approval_id)


class Policy:
    """Client PDP finto con decisione o errore controllabili."""
    def __init__(self, result):
        self.result = result
        self.inputs = []

    def decide(self, value):
        self.inputs.append(value)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class Audit:
    """Sink finto che registra gli eventi o simula un errore di persistenza."""
    def __init__(self, fail=False):
        self.events = []
        self.fail = fail

    def record(self, event):
        if self.fail:
            raise OSError("audit down")
        self.events.append(event)


def descriptor():
    return Descriptor("server", "tool", "Title", "Description", {"type": "object"}, {"type": "string"})


def verdict(label):
    return Verdict(label, 0.25, (), "detector-1")


class EvaluatorTests(unittest.TestCase):
    """Verifica fingerprint esatto, decisione PDP, richieste pending e audit fail-closed."""
    def evaluator(self, decision, *, context=None, repo_fail=False, audit_fail=False, approval_override=None):
        repo = Repository(context, repo_fail, approval_override)
        policy = Policy(PolicyResult(decision, "aegis.tool_access", "1"))
        audit = Audit(audit_fail)
        return EvaluatorService(Fingerprinter(), repo, policy, audit), repo, policy, audit

    def test_exact_fingerprint_context_and_allow_is_audited_before_return(self):
        # L'esito ALLOW è osservabile solo dopo che il sink ha accettato l'evento.
        evaluator, repo, policy, audit = self.evaluator(Decision.ALLOW)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertEqual(repo.lookups[0], ("server", "tool", result.fingerprint))
        self.assertEqual(policy.inputs[0].fingerprint, result.fingerprint)
        self.assertEqual(audit.events[0].decision, Decision.ALLOW)
        self.assertEqual(result.audit_event_id, audit.events[0].event_id)

    def test_existing_pending_approval_is_returned_with_exact_key(self):
        fp = Fingerprint("sha256:" + "a" * 64)
        context = ApprovalContext(False, ApprovalStatus.PENDING, "approval-pending")
        stored = QuarantineRequest("approval-pending", QuarantineKey("server", "tool", fp), ApprovalStatus.PENDING, "admin", datetime.now(timezone.utc))
        evaluator, repo, _, _ = self.evaluator(Decision.ALLOW, context=context, approval_override=stored)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertEqual(result.approval.approval_id, "approval-pending")
        self.assertIs(result.approval.status, ApprovalStatus.PENDING)
        self.assertEqual(result.approval.key, QuarantineKey("server", "tool", fp))
        self.assertIs(result.approval, repo.get("approval-pending"))

    def test_existing_active_approval_is_returned_with_exact_key(self):
        fp = Fingerprint("sha256:" + "a" * 64)
        context = ApprovalContext(True, ApprovalStatus.ACTIVE, "approval-active")
        stored = QuarantineRequest("approval-active", QuarantineKey("server", "tool", fp), ApprovalStatus.ACTIVE, "admin", datetime.now(timezone.utc))
        evaluator, repo, _, _ = self.evaluator(Decision.ALLOW, context=context, approval_override=stored)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertEqual(result.approval.approval_id, "approval-active")
        self.assertIs(result.approval.status, ApprovalStatus.ACTIVE)
        self.assertEqual(result.approval.key, QuarantineKey("server", "tool", fp))
        self.assertIs(result.approval, repo.get("approval-active"))

    def test_existing_context_without_stored_approval_is_denied_and_audited(self):
        context = ApprovalContext(False, ApprovalStatus.PENDING, "missing")
        evaluator, _, _, audit = self.evaluator(Decision.ALLOW, context=context)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertIs(result.policy_result.decision, Decision.DENY)
        self.assertEqual(audit.events[-1].decision, Decision.DENY)
        self.assertEqual(audit.events[-1].error_code, "approval_context_error")

    def test_mismatched_approval_key_is_denied_and_audited(self):
        fp = Fingerprint("sha256:" + "a" * 64)
        context = ApprovalContext(False, ApprovalStatus.PENDING, "wrong-key")
        stored = QuarantineRequest("wrong-key", QuarantineKey("other", "tool", fp), ApprovalStatus.PENDING, "admin", datetime.now(timezone.utc))
        evaluator, _, _, audit = self.evaluator(Decision.ALLOW, context=context, approval_override=stored)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertIs(result.policy_result.decision, Decision.DENY)
        self.assertEqual(audit.events[-1].decision, Decision.DENY)

    def test_mismatched_approval_id_is_denied_and_audited(self):
        fp = Fingerprint("sha256:" + "a" * 64)
        context = ApprovalContext(False, ApprovalStatus.PENDING, "requested-id")
        stored = QuarantineRequest("different-id", QuarantineKey("server", "tool", fp), ApprovalStatus.PENDING, "admin", datetime.now(timezone.utc))
        evaluator, _, _, audit = self.evaluator(Decision.ALLOW, context=context, approval_override=stored)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertIs(result.policy_result.decision, Decision.DENY)
        self.assertEqual(audit.events[-1].decision, Decision.DENY)

    def test_mismatched_approval_status_is_denied_and_audited(self):
        fp = Fingerprint("sha256:" + "a" * 64)
        context = ApprovalContext(False, ApprovalStatus.PENDING, "wrong-status")
        stored = QuarantineRequest("wrong-status", QuarantineKey("server", "tool", fp), ApprovalStatus.ACTIVE, "admin", datetime.now(timezone.utc))
        evaluator, _, _, audit = self.evaluator(Decision.ALLOW, context=context, approval_override=stored)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertIs(result.policy_result.decision, Decision.DENY)
        self.assertEqual(audit.events[-1].decision, Decision.DENY)

    def test_quarantine_is_pending_and_requested_audit_precedes_return(self):
        # La richiesta persistente è idempotente e l'evento contiene il suo ID.
        evaluator, repo, _, audit = self.evaluator(Decision.QUARANTINE)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.SUSPICIOUS))
        self.assertEqual(len(repo.created), 1)
        self.assertEqual(result.approval.status, ApprovalStatus.PENDING)
        self.assertEqual(audit.events[0].event_type, AuditEventType.QUARANTINE_APPROVAL_REQUESTED)
        self.assertEqual(audit.events[0].approval_id, result.approval.approval_id)

    def test_policy_error_and_database_error_are_fail_closed(self):
        # Guasti del PDP o del repository non possono trasformarsi in ALLOW.
        repo = Repository()
        policy = Policy(RuntimeError("OPA timeout"))
        audit = Audit()
        result = EvaluatorService(Fingerprinter(), repo, policy, audit).evaluate(
            descriptor(), verdict(VerdictLabel.BENIGN)
        )
        self.assertEqual(result.policy_result.decision, Decision.DENY)
        self.assertEqual(audit.events[0].error_code, "policy_client_error")

        evaluator, _, _, audit = self.evaluator(Decision.ALLOW, repo_fail=True)
        result = evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))
        self.assertEqual(result.policy_result.decision, Decision.DENY)
        self.assertEqual(audit.events[0].error_code, "quarantine_lookup_error")

    def test_audit_failure_never_returns_evaluation_result(self):
        # Senza conferma del sink non esiste un risultato utilizzabile.
        evaluator, _, _, _ = self.evaluator(Decision.ALLOW, audit_fail=True)
        with self.assertRaises(AuditPersistenceError):
            evaluator.evaluate(descriptor(), verdict(VerdictLabel.BENIGN))


if __name__ == "__main__":
    unittest.main()
