"""Test unitari dei comandi CLI e del loro instradamento ai componenti applicativi."""

import io
import unittest
from unittest.mock import patch

from aegis_security.application import cli


class CLITests(unittest.TestCase):
    """Verifica instradamento dei comandi amministrativi verso i servizi."""
    def test_verify_audit_routes_to_verifier(self):
        # La CLI delega la verifica al verifier già implementato.
        output = io.StringIO()
        with patch.object(cli, "verify_archive") as verify:
            verify.return_value.valid = True
            verify.return_value.records_verified = 3
            verify.return_value.last_sequence = 3
            self.assertEqual(cli.main(["verify-audit"], stdout=output), 0)
        verify.assert_called_once()
        self.assertIn("valid: 3 records", output.getvalue())

    def test_approve_routes_through_coordinator(self):
        # La CLI non replica la sequenza audit-SQLite del coordinatore.
        output = io.StringIO()
        request = type("Request", (), {"approval_id": "id-1"})()
        with patch.object(cli, "SQLiteQuarantineRepository"), \
             patch.object(cli, "JSONLAuditWriter"), \
             patch.object(cli, "ApprovalCoordinator") as coordinator:
            coordinator.return_value.authorize.return_value = request
            self.assertEqual(cli.main(["approve", "id-1", "--actor", "admin"], stdout=output), 0)
            coordinator.return_value.authorize.assert_called_once_with("id-1", "admin")
        self.assertIn("approved: id-1 by admin", output.getvalue())


if __name__ == "__main__":
    unittest.main()
