"""Test d’integrazione del flusso persistente con fingerprinter, SQLite, audit e PDP simulato."""

import tempfile
import unittest
from pathlib import Path

from aegis_security.application import ApprovalCoordinator, EvaluatorService
from aegis_security.audit.jsonl import JSONLAuditWriter, verify_archive
from aegis_security.contracts import Decision, Descriptor, Verdict, VerdictLabel
from aegis_security.fingerprint import JCSFingerprinter
from aegis_security.quarantine.sqlite import SQLiteQuarantineRepository


class ControlledPolicy:
    "Policy finta configurabile per i test d'integrazione."
    def decide(self, policy_input):
        label = policy_input.verdict.label
        if label is VerdictLabel.MALICIOUS:
            decision = Decision.DENY
        elif label is VerdictLabel.BENIGN:
            decision = Decision.ALLOW
        elif policy_input.quarantine.approved:
            decision = Decision.ALLOW
        else:
            decision = Decision.QUARANTINE
        from aegis_security.contracts import PolicyResult
        return PolicyResult(decision, "aegis.tool_access", "1")


class ApplicationIntegrationTests(unittest.TestCase):
    """Verifica il flusso persistente con fingerprint, SQLite, audit e PDP controllabile."""
    def test_persistent_evaluation_approval_and_audit_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = SQLiteQuarantineRepository(root / "quarantine.db")
            audit = JSONLAuditWriter(root / "audit.jsonl")
            evaluator = EvaluatorService(JCSFingerprinter(), repository, ControlledPolicy(), audit)
            descriptor = Descriptor(
                "srv", "tool", "title", "description",
                {"type": "object", "properties": {"x": {"type": "string"}}},
                {"type": "string"},
            )
            verdict = lambda label: Verdict(label, 0.3, (), "test")

            benign = evaluator.evaluate(descriptor, verdict(VerdictLabel.BENIGN))
            self.assertEqual(benign.policy_result.decision, Decision.ALLOW)
            suspicious = evaluator.evaluate(descriptor, verdict(VerdictLabel.SUSPICIOUS))
            self.assertEqual(suspicious.policy_result.decision, Decision.QUARANTINE)
            self.assertEqual(suspicious.approval.status.value, "pending")

            ApprovalCoordinator(repository, audit).authorize(suspicious.approval.approval_id, "admin")
            suspicious_after = evaluator.evaluate(descriptor, verdict(VerdictLabel.SUSPICIOUS))
            self.assertEqual(suspicious_after.policy_result.decision, Decision.ALLOW)
            malicious = evaluator.evaluate(descriptor, verdict(VerdictLabel.MALICIOUS))
            self.assertEqual(malicious.policy_result.decision, Decision.DENY)
            self.assertTrue(verify_archive(root / "audit.jsonl").valid)


if __name__ == "__main__":
    unittest.main()
