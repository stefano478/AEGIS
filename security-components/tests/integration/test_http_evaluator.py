"""Integrazione HTTP, SQLite e audit JSONL con OPA controllato."""

import json
import tempfile
import unittest
from pathlib import Path

try:
    from fastapi.testclient import TestClient
except ImportError:
    TestClient = None

from aegis_security.application import EvaluatorService
from aegis_security.audit.jsonl import JSONLAuditWriter, verify_archive
from aegis_security.contracts import Decision, Descriptor, PolicyResult
from aegis_security.fingerprint import JCSFingerprinter, compute_fingerprint
from aegis_security.http import create_app
from aegis_security.quarantine.sqlite import SQLiteQuarantineRepository


class ControlledPolicy:
    def decide(self, policy_input):
        return PolicyResult(Decision.ALLOW, "aegis.tool_access", "1")


def request_document():
    return {
        "schema_version": 1,
        "descriptor": {
            "server_id": "srv", "tool_id": "tool", "title": "T", "description": "D",
            "input_schema": {"type": "object"}, "output_schema": None,
        },
        "verdict": {"label": "BENIGN", "score": 0.1, "reason_codes": [], "detector_version": "test"},
    }


@unittest.skipIf(TestClient is None, "FastAPI/httpx test dependencies are not installed")
class EvaluatorHTTPIntegrationTests(unittest.TestCase):
    def test_sqlite_and_durable_audit_precede_complete_200_response(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = SQLiteQuarantineRepository(root / "state" / "quarantine.db")
            audit = JSONLAuditWriter(root / "logs" / "audit.jsonl")
            service = EvaluatorService(JCSFingerprinter(), repository, ControlledPolicy(), audit)
            response = TestClient(create_app(service)).post("/v1/evaluate", json=request_document())

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {
                "schema_version": 1,
                "decision": "ALLOW",
                "policy_id": "aegis.tool_access",
                "policy_version": "1",
                "fingerprint": str(compute_fingerprint(Descriptor(
                    "srv", "tool", "T", "D", {"type": "object"}, None
                ))),
                "approval_id": None,
                "approval_status": None,
                "audit_event_id": response.json()["audit_event_id"],
            })
            verification = verify_archive(root / "logs" / "audit.jsonl")
            self.assertTrue(verification.valid)
            self.assertEqual(verification.records_verified, 1)
            record = json.loads((root / "logs" / "audit.jsonl").read_text(encoding="utf-8"))
            self.assertEqual(record["event"]["event_id"], response.json()["audit_event_id"])


if __name__ == "__main__":
    unittest.main()
