# Quarantine SQLite v1

## Schema and lifecycle

The repository uses Python's standard-library `sqlite3` module. Schema
version is stored in SQLite's `PRAGMA user_version`; version 1 creates one
`approvals` table with these fields:

| Column | Meaning |
|---|---|
| `approval_id` | UUID primary key |
| `server_id` | MCP server identity |
| `tool_id` | Tool identity within that server |
| `fingerprint` | Exact `sha256:<lowercase hex>` descriptor fingerprint |
| `status` | `pending` or `active` |
| `requested_by`, `requested_at` | Request attribution and UTC timestamp |
| `activated_by`, `activated_at` | Administrator and UTC activation time; null while pending |

The database enforces `UNIQUE(server_id, tool_id, fingerprint)`, the status
domain, and the relationship between status and activation metadata. Times
are stored as ISO 8601 UTC strings ending in `Z` and returned as timezone-aware
UTC `datetime` values.

Only `pending → active` is supported. A request cannot be deactivated or
reopened by this repository. Repeating `create_pending` for the same tuple
returns the existing request and preserves its current status and original
request attribution. A different server, tool, or fingerprint forms a
different request. In particular, a changed fingerprint never inherits an
active approval.

`get_context(server_id, tool_id, fingerprint)` queries the exact tuple:

- exact `active` row: `approved=True`, `status=ACTIVE`, with its approval ID;
- exact `pending` row: `approved=False`, `status=PENDING`, with its approval ID;
- no exact row: `approved=False`, `status=NONE`, no approval ID.

The repository is storage only. It does not decide policy and does not permit
an approval to override a `MALICIOUS` verdict.

## Transactions, concurrency, and durability

Each operation opens and closes its own SQLite connection. Mutations use
`BEGIN IMMEDIATE`, which obtains SQLite's reserved write lock before reading
and changing state. The unique constraint remains the final defense against
duplicate rows. These guarantees apply across threads and processes without
depending on a Python in-memory lock.

The repository enables `PRAGMA journal_mode=WAL`, `foreign_keys=ON`,
`synchronous=FULL`, and a configurable `busy_timeout` (default 5000 ms).
WAL supports concurrent readers while a writer commits; SQLite still
serializes writers. `foreign_keys` is enabled consistently for future schema
relations, although v1 has none. `synchronous=FULL` favors durability of a
committed approval over write throughput. A busy timeout bounds contention;
expiration is returned as a storage error rather than silently retried.

Initialization is transactional. A database with `user_version=0` is
initialized to v1; the current version is validated on every open. Newer
versions and malformed schemas fail closed. Future schema changes must add a
new migration and advance `user_version`; the repository does not attempt
automatic repair of invalid databases.

## Future Audit coordination

The repository does not write audit events. The later application layer must
record and durably sync `quarantine.approval_authorized` before calling
`activate(approval_id, admin_id)`. If audit fails, activation must not be
called. The repository's `activate` transaction updates status, approver, and
activation timestamp atomically. This boundary keeps audit coordination out
of SQLite storage code.

## Deployment limit

SQLite is a local database for one host and a shared local filesystem. WAL and
SQLite file locking are not a coordination service for multiple hosts over
arbitrary network filesystems. A multi-host deployment needs a server
database or another shared transactional store with supported locking
semantics.
