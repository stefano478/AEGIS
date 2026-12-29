"""Composizione runtime del servizio HTTP Evaluator."""

from __future__ import annotations

import os

from aegis_security.audit.jsonl import JSONLAuditWriter
from aegis_security.fingerprint import JCSFingerprinter
from aegis_security.http import create_app
from aegis_security.policy.opa import OPAClient
from aegis_security.quarantine.sqlite import SQLiteQuarantineRepository

from .evaluator import EvaluatorService


def build_evaluator() -> EvaluatorService:
    """Costruisce una volta le dipendenze persistenti e il core applicativo."""
    repository = SQLiteQuarantineRepository(os.environ.get("AEGIS_QUARANTINE_DB", "./quarantine.db"))
    audit = JSONLAuditWriter(os.environ.get("AEGIS_AUDIT_LOG", "./audit.jsonl"))
    policy = OPAClient(
        os.environ.get("AEGIS_OPA_URL", "http://127.0.0.1:8181"),
        timeout=float(os.environ.get("AEGIS_OPA_TIMEOUT", "1")),
    )
    return EvaluatorService(JCSFingerprinter(), repository, policy, audit)


def create_runtime_app():
    """Crea app e singleton di processo senza inizializzare dipendenze per richiesta."""
    return create_app(build_evaluator())


def main() -> None:
    """Avvia Uvicorn con indirizzo e porta configurabili via ambiente."""
    import uvicorn

    uvicorn.run(
        "aegis_security.application.runtime:create_runtime_app",
        factory=True,
        host=os.environ.get("AEGIS_HTTP_HOST", "0.0.0.0"),
        port=int(os.environ.get("AEGIS_HTTP_PORT", "8080")),
        timeout_graceful_shutdown=10,
    )
