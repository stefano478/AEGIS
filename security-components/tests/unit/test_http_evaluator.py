"""Test HTTP di contratto e fail-closed dell'Evaluator."""

import json
import asyncio
import unittest
from unittest.mock import Mock

try:
    from fastapi.testclient import TestClient
except ImportError:  # Dipendenza opzionale di test non installata.
    TestClient = None

from aegis_security.application import EvaluatorService
from aegis_security.application.errors import AuditPersistenceError, EvaluationError
from aegis_security.contracts import (
    ApprovalStatus, Decision, EvaluationResult, Fingerprint, PolicyResult,
    QuarantineKey, QuarantineRequest, Verdict, VerdictLabel,
)
from aegis_security.http.evaluator import create_app


def valid_request():
    return {
        "schema_version": 1,
        "descriptor": {
            "server_id": "srv", "tool_id": "tool", "title": "T", "description": "D",
            "input_schema": None, "output_schema": {},
        },
        "verdict": {"label": "BENIGN", "score": 0.1, "reason_codes": [], "detector_version": "test"},
    }


@unittest.skipIf(TestClient is None, "FastAPI/httpx test dependencies are not installed")
class HTTPAdapterTests(unittest.TestCase):
    def setUp(self):
        self.evaluator = Mock(spec=EvaluatorService)
        self.client = TestClient(create_app(self.evaluator))

    def result(self, decision=Decision.ALLOW, approval=None):
        return EvaluationResult(
            Fingerprint("sha256:" + "a" * 64),
            Verdict(VerdictLabel.BENIGN, 0.1, (), "test"),
            PolicyResult(decision, "aegis.tool_access", "1"), approval, "event-1",
        )

    def post_raw(self, body):
        return self.client.post("/v1/evaluate", content=body, headers={"content-type": "application/json"})

    def test_health_returns_exact_status_without_calling_evaluator(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/json; charset=utf-8")
        self.assertEqual(response.json(), {"status": "ok"})
        self.evaluator.evaluate.assert_not_called()

    def test_valid_request_calls_evaluator_once_and_returns_exact_fields(self):
        self.evaluator.evaluate.return_value = self.result()
        response = self.client.post("/v1/evaluate", json=valid_request())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.json()), {
            "schema_version", "decision", "policy_id", "policy_version", "fingerprint",
            "approval_id", "approval_status", "audit_event_id",
        })
        self.assertEqual(response.headers["content-type"], "application/json; charset=utf-8")
        self.evaluator.evaluate.assert_called_once()

    def test_evaluator_runs_outside_event_loop(self):
        class ThreadCheckingEvaluator:
            calls = 0

            def evaluate(inner_self, descriptor, verdict):
                inner_self.calls += 1
                try:
                    asyncio.get_running_loop()
                except RuntimeError:
                    return self.result()
                raise AssertionError("Evaluator ran on an event-loop thread")

        fake = ThreadCheckingEvaluator()
        response = TestClient(create_app(fake)).post("/v1/evaluate", json=valid_request())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(fake.calls, 1)

    def test_plain_fake_evaluator_can_be_injected_and_called_once(self):
        class FakeEvaluator:
            def __init__(inner_self):
                inner_self.calls = 0

            def evaluate(inner_self, descriptor, verdict):
                inner_self.calls += 1
                return self.result(Decision.DENY)

        fake = FakeEvaluator()
        response = TestClient(create_app(fake)).post("/v1/evaluate", json=valid_request())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["decision"], "DENY")
        self.assertEqual(fake.calls, 1)

    def test_all_decisions_return_200(self):
        for decision in Decision:
            with self.subTest(decision=decision):
                self.evaluator.reset_mock()
                self.evaluator.evaluate.return_value = self.result(decision)
                self.assertEqual(self.client.post("/v1/evaluate", json=valid_request()).status_code, 200)

    def test_pending_and_active_approval_metadata(self):
        key = QuarantineKey("srv", "tool", Fingerprint("sha256:" + "a" * 64))
        for status in (ApprovalStatus.PENDING, ApprovalStatus.ACTIVE):
            with self.subTest(status=status):
                approval = QuarantineRequest("approval-1", key, status, "admin", __import__("datetime").datetime.now(__import__("datetime").timezone.utc))
                self.evaluator.evaluate.return_value = self.result(Decision.ALLOW, approval)
                response = self.client.post("/v1/evaluate", json=valid_request())
                self.assertEqual(response.json()["approval_id"], "approval-1")
                self.assertEqual(response.json()["approval_status"], status.value)

    def test_invalid_requests_never_call_evaluator(self):
        invalid = []
        body = valid_request(); del body["descriptor"]["title"]; invalid.append(json.dumps(body))
        body = valid_request(); body["schema_version"] = True; invalid.append(json.dumps(body))
        body = valid_request(); body["verdict"]["label"] = "OTHER"; invalid.append(json.dumps(body))
        for score in (None, True, "0.2", float("nan"), float("inf"), -0.1, 1.1):
            body = valid_request(); body["verdict"]["score"] = score; invalid.append(json.dumps(body))
        for codes in ("bad", [""], [1]):
            body = valid_request(); body["verdict"]["reason_codes"] = codes; invalid.append(json.dumps(body))
        invalid.extend(("{", '{"x":1,"x":2}'))
        invalid.append(b'{"schema_version":1}\xff'.decode("latin-1").encode("latin-1"))
        for body in invalid:
            response = self.post_raw(body)
            self.assertEqual(response.status_code, 400)
        self.evaluator.evaluate.assert_not_called()

    def test_error_mapping(self):
        for error, status, code in (
            (EvaluationError("bad fp", error_code="fingerprint_error"), 422, "fingerprint_error"),
            (AuditPersistenceError("audit failed", event_id="event", cause=OSError()), 503, "audit_persistence_error"),
            (RuntimeError("unexpected"), 500, "internal_error"),
        ):
            self.evaluator.evaluate.side_effect = error
            response = self.client.post("/v1/evaluate", json=valid_request())
            self.assertEqual(response.status_code, status)
            self.assertEqual(response.json()["error_code"], code)
            self.assertNotIn("unexpected", response.json()["message"])
            self.evaluator.evaluate.side_effect = None

    def test_internal_exception_details_are_not_returned(self):
        self.evaluator.evaluate.side_effect = RuntimeError("secret database password")
        response = self.client.post("/v1/evaluate", json=valid_request())
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {
            "error_code": "internal_error",
            "message": "Internal evaluator error",
        })
        self.assertNotIn("secret database password", response.text)

    def test_audit_persistence_error_uses_stable_message(self):
        self.evaluator.evaluate.side_effect = AuditPersistenceError(
            "secret audit path", event_id="event", cause=OSError("secret filesystem detail")
        )
        response = self.client.post("/v1/evaluate", json=valid_request())
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {
            "error_code": "audit_persistence_error",
            "message": "Audit persistence failed",
        })
        self.assertNotIn("secret", response.text)


if __name__ == "__main__":
    unittest.main()
