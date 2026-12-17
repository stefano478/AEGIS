# Policy Engine OPA/Rego v1

## Components and contract

OPA runs as an independent process. `aegis_security.policy.opa.OPAClient` uses
the standard-library `urllib` client to implement the existing
`contracts.PolicyClient` protocol. It does not embed OPA or provide an HTTP
server. Input and output use the existing `PolicyInput`, `PolicyResult`,
`Decision`, `VerdictLabel`, and `ApprovalContext` contracts.

The named decision is `data.aegis.policy.decision`, requested at:

```text
POST http://127.0.0.1:8181/v1/data/aegis/policy/decision
Content-Type: application/json
```

Request envelope:

```json
{
  "input": {
    "schema_version": 1,
    "descriptor": {
      "server_id": "server-a",
      "tool_id": "tool-a",
      "title": "Example",
      "description": "Example tool",
      "input_schema": {"type": "object"},
      "output_schema": {"type": "object"}
    },
    "fingerprint": "sha256:<64 lowercase hexadecimal characters>",
    "verdict": {
      "label": "SUSPICIOUS",
      "score": 0.7,
      "reason_codes": ["reason-a"],
      "detector_version": "detector-v1"
    },
    "quarantine": {
      "approved": false,
      "status": "pending",
      "approval_id": "approval-id-or-null"
    }
  }
}
```

The `status` wire values come from the Python enum and are lowercase:
`none`, `pending`, `active`. The OPA response must contain an object in
`result` with string fields `decision`, `policy_id`, and `policy_version`.
The policy identifier is `aegis.tool_access`; the initial policy version is
`1`. The Python client rejects any result whose identifier or version differs
from these exact expected values.

## Decision matrix and validation

| Verdict | Quarantine context | Decision |
|---|---|---|
| `BENIGN` | Any coherent context | `ALLOW` |
| `SUSPICIOUS` | `none` or `pending`, not approved | `QUARANTINE` |
| `SUSPICIOUS` | `active`, approved, non-empty approval ID | `ALLOW` |
| `MALICIOUS` | Any coherent context, including active approval | `DENY` |
| `UNKNOWN` | Any coherent context | `DENY` |

The Rego module validates schema version, required descriptor fields and
types, fingerprint syntax, verdict label, score range/type, reason code types,
detector version type, and quarantine status consistency. `score` must be a
number from 0 through 1; it does not change the matrix. Missing or incoherent
input evaluates to the default `DENY`.

## Approval trust boundary

OPA evaluates the `ApprovalContext` it receives; it does not query SQLite or
verify the origin of that context. In a future integration, the caller must
set `approved: true` only after the quarantine repository finds an `active`
approval for the exact `server_id + tool_id + fingerprint` tuple. OPA still
returns `DENY` for `MALICIOUS`, regardless of approval context.

## Failure handling

The Python client raises `PolicyEvaluationError` for connection failures,
timeouts, non-2xx HTTP responses, malformed JSON, missing `result`, missing
required response fields, or unknown decisions. It never substitutes an
`ALLOW`; the calling application must treat this exception as `DENY`.
An undefined OPA decision (which can appear as a successful response without
`result`) is also an error. No response cache is used.

## Run and test OPA

With an OPA binary available, start the standalone service from the repository
root:

```sh
opa run --server --addr 127.0.0.1:8181 \
  src/aegis_security/policy/opa/policies/aegis.rego
```

Then query the named decision with the JSON request above. Run Rego unit tests:

```sh
opa test src/aegis_security/policy/opa/policies/aegis.rego \
  src/aegis_security/policy/opa/tests/aegis_test.rego -v
```

The Python client uses only the standard library, so this phase adds no Python
runtime dependency. OPA itself is an external executable/service and must be
version-pinned by the deployment environment.
