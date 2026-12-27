"""CLI amministrativa basata sul coordinatore applicativo."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import timezone
from pathlib import Path
from typing import Sequence, TextIO

from aegis_security.audit.jsonl import JSONLAuditWriter, verify_archive
from aegis_security.contracts import ApprovalStatus
from aegis_security.quarantine.sqlite import SQLiteQuarantineRepository

from .approvals import ApprovalCoordinator


def _utc_text(value) -> str:
    """Formatta un datetime aware in UTC con il suffisso ISO 8601 Z."""
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _build_parser() -> argparse.ArgumentParser:
    """Costruisce il parser dei comandi e delle opzioni amministrative."""
    parser = argparse.ArgumentParser(prog="quarantine-admin")
    parser.add_argument(
        "--database",
        default=os.environ.get("AEGIS_QUARANTINE_DB", "./quarantine.db"),
        help="SQLite quarantine database path (or AEGIS_QUARANTINE_DB)",
    )
    parser.add_argument(
        "--audit-log",
        default=os.environ.get("AEGIS_AUDIT_LOG", "./audit.jsonl"),
        help="JSONL audit archive path (or AEGIS_AUDIT_LOG)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    list_parser = commands.add_parser("list", help="list quarantine approval requests")
    list_parser.add_argument("--status", choices=("pending", "active"))

    show_parser = commands.add_parser("show", help="show one approval request")
    show_parser.add_argument("approval_id")

    approve_parser = commands.add_parser("approve", help="authorize a pending request")
    approve_parser.add_argument("approval_id")
    approve_parser.add_argument("--actor", required=True, help="administrator attribution ID")

    commands.add_parser("verify-audit", help="verify the complete JSONL audit chain")
    return parser


def _print_request(request, output: TextIO, activation=None) -> None:
    """Stampa i dati della richiesta e, se presente, dell'attivazione."""
    print(f"approval_id: {request.approval_id}", file=output)
    print(f"server_id: {request.key.server_id}", file=output)
    print(f"tool_id: {request.key.tool_id}", file=output)
    print(f"fingerprint: {request.key.fingerprint}", file=output)
    print(f"status: {request.status.value}", file=output)
    print(f"requested_by: {request.requested_by}", file=output)
    print(f"requested_at: {_utc_text(request.requested_at)}", file=output)
    if activation is not None:
        print(f"activated_by: {activation.activated_by}", file=output)
        print(f"activated_at: {_utc_text(activation.activated_at)}", file=output)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    """Esegue il comando amministrativo selezionato.

    Args:
        argv: Argomenti opzionali; se assenti vengono letti dalla riga di comando.
        stdout: Flusso di uscita sostituibile, utile anche nei test.
        stderr: Flusso errori sostituibile, utile anche nei test.

    Returns:
        Codice zero per il successo e nonzero per errori o archivio non valido.
    """
    output = stdout or sys.stdout
    error_output = stderr or sys.stderr
    args = _build_parser().parse_args(argv)

    try:
        if args.command == "verify-audit":
            result = verify_archive(args.audit_log)
            if result.valid:
                print(
                    f"valid: {result.records_verified} records; last sequence {result.last_sequence}",
                    file=output,
                )
                return 0
            issue = result.issue
            print(
                f"invalid: {issue.code} at line {issue.line}: {issue.message}",
                file=error_output,
            )
            return 1

        repository = SQLiteQuarantineRepository(args.database)
        if args.command == "list":
            status = ApprovalStatus(args.status) if args.status else None
            requests = repository.list_approvals(status)
            if not requests:
                print("no approval requests", file=output)
                return 0
            for request in requests:
                print(
                    f"{request.approval_id}\t{request.status.value}\t"
                    f"{request.key.server_id}\t"
                    f"{request.key.tool_id}\t{request.key.fingerprint}",
                    file=output,
                )
            return 0

        if args.command == "show":
            request = repository.get_by_id(args.approval_id)
            if request is None:
                print(f"approval {args.approval_id!r} not found", file=error_output)
                return 1
            activation = repository.get_activation_metadata(args.approval_id)
            _print_request(request, output, activation)
            return 0

        if args.command == "approve":
            audit = JSONLAuditWriter(args.audit_log)
            request = ApprovalCoordinator(repository, audit).authorize(args.approval_id, args.actor)
            print(f"approved: {request.approval_id} by {args.actor}", file=output)
            return 0

        print(f"unsupported command {args.command!r}", file=error_output)
        return 2
    except Exception as exc:
        print(f"error: {exc}", file=error_output)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
