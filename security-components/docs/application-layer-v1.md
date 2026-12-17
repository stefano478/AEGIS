# Application Layer v1

## Architecture and responsibility

`EvaluatorService` coordinates the existing descriptor fingerprinter, quarantine repository, OPA `PolicyClient`, and synchronous `AuditSink`. It does not duplicate policy rules: OPA is the decision point. `ApprovalCoordinator` owns the administrative sequence around the existing SQLite repository and audit writer. The CLI is an adapter over those components; this package does not provide an HTTP server or Gateway integration.

All dependencies are injected into the services. Evaluation returns the existing `EvaluationResult` contract, and application failures use explicit exceptions from `application.errors`.

## Evaluation flow

1. Fingerprint all six descriptor fields with the existing RFC 8785 fingerprinter.
2. Read approval context by exact `server_id`, `tool_id`, and fingerprint.
3. Build the existing `PolicyInput` and ask OPA for a `PolicyResult`.
4. On `QUARANTINE`, call idempotent `create_pending`, then record `quarantine.approval_requested` with the approval ID.
5. On ALLOW or DENY, record `tool.decision` with the decision and policy metadata.
6. Return only after synchronous `AuditSink.record` completes. The JSONL implementation includes flush and fsync.

An OPA `PolicyEvaluationError`, transport failure, or invalid response yields an operational DENY that is audited with an `error_code`. A quarantine database lookup/request failure similarly yields an audited DENY. A fingerprinting failure is audited as DENY and then raised as `EvaluationError`. If required audit persistence fails, `AuditPersistenceError` is raised and no evaluation result is usable. Audit failure after a pending row was created can leave a pending row without its requested event; a retry uses the unique exact-key row and can write the event without creating a duplicate.

## Approval flow and cross-store consistency

`ApprovalCoordinator.authorize` reads the request and requires PENDING. It durably records `quarantine.approval_authorized` with the supplied administrator attribution, activates the SQLite row, then records `quarantine.approval_activated` only after activation returned ACTIVE. An ACTIVE request is rejected without another activation event.

SQLite and JSONL do not share an atomic transaction. Possible intermediate states are handled explicitly:

- If authorization audit fails, SQLite is not activated.
- If authorization is recorded and SQLite activation fails, the row remains PENDING; the authorized event remains as an audit of the attempted operation, and a retry is permitted.
- If activation commits and the follow-up audit fails, the row stays ACTIVE and `PostActivationAuditError` reports the committed state. There is no rollback claim. Operators should verify the audit archive and reconcile the active row with the missing activation event before relying on audit completeness.
- If two coordinators race, SQLite serializes the transition. A caller that observes a competing committed activation returns that active state without inventing a second activation event.

The actor ID is attribution supplied by the CLI caller, not authentication. Deployments must protect the CLI and its database/log files with operating-system access controls and provide administrator authentication outside this component.

## Administrative CLI

Install the package to expose `quarantine-admin`, or run `python cmd/quarantine_admin.py`. Global path arguments precede the command:

```text
quarantine-admin [--database PATH] [--audit-log PATH] list [--status pending|active]
quarantine-admin [--database PATH] [--audit-log PATH] show APPROVAL_ID
quarantine-admin [--database PATH] [--audit-log PATH] approve APPROVAL_ID --actor ADMIN_ID
quarantine-admin [--database PATH] [--audit-log PATH] verify-audit
```

Defaults are `./quarantine.db` and `./audit.jsonl`. Override them with `--database` and `--audit-log`, or set `AEGIS_QUARANTINE_DB` and `AEGIS_AUDIT_LOG`. `show` includes activation metadata when the record is ACTIVE. `verify-audit` checks the complete archive and exits nonzero on integrity failure.

## Operational limits

The current stores are local: SQLite supplies transactional state transitions and JSONL supplies a separately synchronized append-only hash chain. There is no cross-store atomic commit. The actor string does not prove identity. The local unauthenticated hash chain detects accidental or partial tampering but can be rewritten by an attacker with write access; external anchoring and authenticated administrator identity are outside this component's guarantees.
