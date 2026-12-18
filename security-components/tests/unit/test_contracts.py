"""Test unitari delle invarianti e delle validazioni dei modelli condivisi."""

from datetime import datetime, timezone
import unittest

from aegis_security.contracts import (
    ApprovalContext,
    ApprovalStatus,
    AuditEvent,
    AuditEventType,
    Decision,
    Descriptor,
    Fingerprint,
    PolicyInput,
    PolicyResult,
    Verdict,
    VerdictLabel,
)


VALID_FP = "sha256:" + "a" * 64


def descriptor(**changes):
    fields = {
        "server_id": "server-a",
        "tool_id": "tool-a",
        "title": "Example",
        "description": "Example tool",
        "input_schema": {"type": "object", "properties": {}},
        "output_schema": {"type": "object"},
    }
    fields.update(changes)
    return Descriptor(**fields)


def verdict(label=VerdictLabel.SUSPICIOUS, score=0.75):
    return Verdict(label, score, ("reason_code",), "detector-v1")


class ContractTests(unittest.TestCase):
    """Verifica invarianti, tipi e validazioni dei contratti condivisi."""
    def test_fingerprint_contract_requires_sha256_lowercase_hex(self):
        self.assertEqual(str(Fingerprint(VALID_FP)), VALID_FP)
        for invalid in ("", "sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha512:" + "a" * 64):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                Fingerprint(invalid)

    def test_descriptor_rejects_values_not_representable_as_json(self):
        invalid_values = (float("nan"), float("inf"), {1: "non-string key"}, {"bad": object()})
        for value in invalid_values:
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                descriptor(input_schema=value)

    def test_descriptor_requires_server_and_tool_identity(self):
        for changes in ({"server_id": " "}, {"tool_id": ""}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                descriptor(**changes)

    def test_policy_input_accepts_well_formed_pending_context(self):
        item = PolicyInput(
            1,
            descriptor(),
            Fingerprint(VALID_FP),
            verdict(),
            ApprovalContext(False, ApprovalStatus.PENDING, "approval-1"),
        )
        self.assertEqual(item.quarantine.status, ApprovalStatus.PENDING)

    def test_policy_input_rejects_invalid_schema_version(self):
        for version in (True, 0, 2, "1"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                PolicyInput(
                    version,
                    descriptor(),
                    Fingerprint(VALID_FP),
                    verdict(),
                    ApprovalContext(False, ApprovalStatus.NONE),
                )

    def test_policy_input_rejects_mismatched_component_types(self):
        with self.assertRaises(ValueError):
            PolicyInput(1, {}, Fingerprint(VALID_FP), verdict(), ApprovalContext(False, ApprovalStatus.NONE))

    def test_quarantine_context_rejects_incoherent_approval_state(self):
        invalid_contexts = (
            (True, ApprovalStatus.PENDING, "approval-1"),
            (True, ApprovalStatus.ACTIVE, None),
            (False, ApprovalStatus.ACTIVE, "approval-1"),
            (False, ApprovalStatus.NONE, ""),
        )
        for approved, status, approval_id in invalid_contexts:
            with self.subTest(status=status, approved=approved), self.assertRaises(ValueError):
                ApprovalContext(approved, status, approval_id)

    def test_verdict_rejects_invalid_scores(self):
        for score in (None, float("nan"), float("inf"), float("-inf"), -0.01, 1.01, True, "0.5"):
            with self.subTest(score=score), self.assertRaises(ValueError):
                verdict(score=score)

    def test_policy_result_uses_only_declared_decisions(self):
        result = PolicyResult(Decision.DENY, "aegis.tool_access", "1")
        self.assertIs(result.decision, Decision.DENY)
        with self.assertRaises(ValueError):
            PolicyResult("ALLOW", "aegis.tool_access", "1")

    def test_audit_contract_distinguishes_authorization_from_activation(self):
        authorized = AuditEvent(
            event_id="event-1",
            timestamp=datetime.now(timezone.utc),
            event_type=AuditEventType.QUARANTINE_APPROVAL_AUTHORIZED,
            actor_id="admin-1",
            approval_id="approval-1",
            approval_status=ApprovalStatus.PENDING,
        )
        activated = AuditEvent(
            event_id="event-2",
            timestamp=datetime.now(timezone.utc),
            event_type=AuditEventType.QUARANTINE_APPROVAL_ACTIVATED,
            actor_id="system",
            approval_id="approval-1",
            approval_status=ApprovalStatus.ACTIVE,
        )
        self.assertEqual(authorized.event_type.value, "quarantine.approval_authorized")
        self.assertEqual(activated.event_type.value, "quarantine.approval_activated")


if __name__ == "__main__":
    unittest.main()
