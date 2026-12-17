"""Test unitari del protocollo REST OPA, della validazione risposta e del fail-closed."""

import json
import unittest
from urllib.error import HTTPError, URLError
from unittest.mock import patch

from aegis_security.contracts import (
    ApprovalContext,
    ApprovalStatus,
    Decision,
    Descriptor,
    Fingerprint,
    PolicyInput,
    PolicyResult,
    Verdict,
    VerdictLabel,
)
from aegis_security.policy.opa import OPAClient, PolicyEvaluationError


class FakeResponse:
    """Risposta HTTP controllabile usata nei test del client OPA."""
    def __init__(self, body, status=200):
        self.body = body if isinstance(body, bytes) else body.encode("utf-8")
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def getcode(self):
        return self.status

    def read(self):
        return self.body


def make_policy_input(quarantine=None):
    return PolicyInput(
        schema_version=1,
        descriptor=Descriptor(
            server_id="server-a",
            tool_id="tool-a",
            title="A tool",
            description="Reads data",
            input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
            output_schema={"type": "object"},
        ),
        fingerprint=Fingerprint("sha256:" + "a" * 64),
        verdict=Verdict(VerdictLabel.SUSPICIOUS, 0.7, ("reason-a",), "detector-v1"),
        quarantine=quarantine or ApprovalContext(False, ApprovalStatus.PENDING, "approval-1"),
    )


class OPAClientTests(unittest.TestCase):
    """Verifica serializzazione, risposte e comportamento fail-closed del client OPA."""
    def setUp(self):
        self.client = OPAClient("http://opa.example:8181/", timeout=2.5)
        self.result_body = json.dumps({
            "result": {
                "decision": "QUARANTINE",
                "policy_id": "aegis.tool_access",
                "policy_version": "1",
            }
        })

    def test_sends_expected_endpoint_method_headers_and_payload(self):
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse(self.result_body)) as urlopen:
            self.client.decide(make_policy_input())

        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "http://opa.example:8181/v1/data/aegis/policy/decision")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 2.5)
        body = json.loads(request.data)
        self.assertEqual(set(body), {"input"})
        policy_input = body["input"]
        self.assertEqual(policy_input["schema_version"], 1)
        self.assertEqual(policy_input["descriptor"]["server_id"], "server-a")
        self.assertEqual(policy_input["descriptor"]["tool_id"], "tool-a")
        self.assertEqual(policy_input["fingerprint"], "sha256:" + "a" * 64)
        self.assertEqual(policy_input["verdict"], {
            "label": "SUSPICIOUS",
            "score": 0.7,
            "reason_codes": ["reason-a"],
            "detector_version": "detector-v1",
        })
        self.assertEqual(policy_input["quarantine"], {
            "approved": False,
            "status": "pending",
            "approval_id": "approval-1",
        })

    def test_converts_valid_opa_response_to_policy_result(self):
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse(self.result_body)):
            result = self.client.decide(make_policy_input())
        self.assertEqual(result, PolicyResult(Decision.QUARANTINE, "aegis.tool_access", "1"))

    def test_mismatched_policy_id_is_rejected(self):
        # Anche una risposta sintatticamente corretta è rifiutata se proviene da un'altra policy.
        body = json.dumps({
            "result": {
                "decision": "ALLOW",
                "policy_id": "some.other.policy",
                "policy_version": "1",
            }
        })
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse(body)):
            with self.assertRaisesRegex(PolicyEvaluationError, "policy_id"):
                self.client.decide(make_policy_input())

    def test_mismatched_policy_version_is_rejected(self):
        # Una versione inattesa non può sostituire silenziosamente la policy approvata.
        body = json.dumps({
            "result": {
                "decision": "ALLOW",
                "policy_id": "aegis.tool_access",
                "policy_version": "2",
            }
        })
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse(body)):
            with self.assertRaisesRegex(PolicyEvaluationError, "policy_version"):
                self.client.decide(make_policy_input())

    def test_active_approval_is_serialized_from_existing_contract(self):
        context = ApprovalContext(True, ApprovalStatus.ACTIVE, "approval-active")
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse(self.result_body)) as urlopen:
            self.client.decide(make_policy_input(context))
        body = json.loads(urlopen.call_args.args[0].data)
        self.assertEqual(body["input"]["quarantine"], {
            "approved": True,
            "status": "active",
            "approval_id": "approval-active",
        })

    def test_timeout_raises_fail_closed_error(self):
        with patch("aegis_security.policy.opa.client.urlopen", side_effect=TimeoutError("late")):
            with self.assertRaises(PolicyEvaluationError):
                self.client.decide(make_policy_input())

    def test_connection_error_raises_fail_closed_error(self):
        with patch("aegis_security.policy.opa.client.urlopen", side_effect=URLError("offline")):
            with self.assertRaises(PolicyEvaluationError):
                self.client.decide(make_policy_input())

    def test_http_error_raises_fail_closed_error(self):
        error = HTTPError(self.client.endpoint, 503, "unavailable", {}, None)
        with patch("aegis_security.policy.opa.client.urlopen", side_effect=error):
            with self.assertRaisesRegex(PolicyEvaluationError, "HTTP 503"):
                self.client.decide(make_policy_input())

    def test_malformed_json_raises_fail_closed_error(self):
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse("{")):
            with self.assertRaisesRegex(PolicyEvaluationError, "malformed JSON"):
                self.client.decide(make_policy_input())

    def test_missing_result_raises_fail_closed_error(self):
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse("{}")):
            with self.assertRaises(PolicyEvaluationError):
                self.client.decide(make_policy_input())

    def test_unknown_decision_raises_fail_closed_error(self):
        body = json.dumps({
            "result": {
                "decision": "MAYBE",
                "policy_id": "aegis.tool_access",
                "policy_version": "1",
            }
        })
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse(body)):
            with self.assertRaisesRegex(PolicyEvaluationError, "unknown decision"):
                self.client.decide(make_policy_input())

    def test_missing_required_policy_result_fields_raise_error(self):
        cases = (
            {"decision": "ALLOW", "policy_version": "1"},
            {"decision": "ALLOW", "policy_id": "p"},
            {"policy_id": "p", "policy_version": "1"},
        )
        for result in cases:
            with self.subTest(result=result), patch(
                "aegis_security.policy.opa.client.urlopen",
                return_value=FakeResponse(json.dumps({"result": result})),
            ), self.assertRaises(PolicyEvaluationError):
                self.client.decide(make_policy_input())

    def test_operational_errors_never_return_allow(self):
        # Tutti i guasti di trasporto o risposta terminano come errore fail-closed.
        failures = (
            TimeoutError("late"),
            URLError("offline"),
            HTTPError(self.client.endpoint, 500, "bad", {}, None),
        )
        for failure in failures:
            with self.subTest(failure=type(failure).__name__), patch(
                "aegis_security.policy.opa.client.urlopen", side_effect=failure
            ):
                with self.assertRaises(PolicyEvaluationError):
                    self.client.decide(make_policy_input())

    def test_invalid_success_http_status_is_rejected(self):
        with patch("aegis_security.policy.opa.client.urlopen", return_value=FakeResponse(self.result_body, 302)):
            with self.assertRaises(PolicyEvaluationError):
                self.client.decide(make_policy_input())


if __name__ == "__main__":
    unittest.main()
