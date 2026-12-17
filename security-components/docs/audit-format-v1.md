# AEGIS JSONL Audit Format v1

## Record format

The archive is UTF-8 JSON Lines. Each record is one RFC 8785 canonical JSON
object followed by exactly one LF byte (`0x0a`):

```json
{
  "format_version": 1,
  "sequence": 1,
  "previous_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "event": {},
  "event_hash": "<64 lowercase hexadecimal characters>"
}
```

The event body is derived from the shared `contracts.AuditEvent` model. Its
timestamp is rendered in UTC with a `Z` suffix. Enum values are written as
their stable string values. No additional event model is defined by the JSONL
adapter.

## Hash chain

The genesis `previous_hash` is 64 lowercase zeroes (32 zero bytes). Sequence
starts at 1 and increases by exactly one. For each record, construct the
object containing `format_version`, `sequence`, `previous_hash`, and `event`,
excluding `event_hash`. Canonicalize it with RFC 8785, encode as UTF-8 (the
canonicalizer returns UTF-8 bytes), and calculate SHA-256. Store the digest as
64 lowercase hexadecimal characters without a `sha256:` prefix.

Formally:

```text
event_hash[n] = hex_lower(SHA256(JCS_UTF8({
  format_version: 1,
  sequence: n,
  previous_hash: event_hash[n-1] or genesis,
  event: event[n]
})))
```

The complete record, now including `event_hash`, is serialized with RFC 8785
and terminated by LF. The newline is not included in the hash.

## Append and verification

The writer first validates the archive at construction. For every append, it
acquires a per-path thread lock and an exclusive `fcntl.flock` on the sidecar
`<archive>.lock`. While both locks are held, it rereads and verifies the entire
archive, obtains the latest sequence and hash, appends the next canonical
record, flushes it, and calls `os.fsync()` before returning success. Thus
separate writer instances and processes do not rely on cached chain heads.
When the archive file is first created, the writer also synchronizes its
containing directory so the new directory entry is persisted on supported
macOS/Linux filesystems.

Verification checks every line's UTF-8 and JSON syntax, exact record fields,
format version, consecutive sequence, previous-hash link, event hash, and
canonical line encoding. Empty files are valid. Missing final LF, blank lines,
malformed JSON, unsupported versions, or any mismatch make the archive
invalid. A failed verification blocks writer construction and subsequent
appends.

If append, flush, or `fsync` fails, the current writer is poisoned and refuses
further events. Recovery requires closing it and constructing a new writer,
which performs a full verification. The interrupted write may have left no
record, a complete record, or a truncated final line; reopening will verify
the actual bytes and will not repair or truncate them automatically.

The sidecar lock uses `fcntl.flock`, supported on macOS and Linux. The lock
file must be on a filesystem that honors advisory locks. All writers must use
the same archive path and sidecar convention.

## Security limit

The local hash chain is not authenticated. It detects accidental corruption
and changes when a trusted copy of a later hash is available, but an attacker
with write access to the archive can rewrite the entire file and recalculate
all hashes. Without external anchoring or a separately retained trusted head,
it also cannot prove that the entire tail of the archive was deleted or rolled
back. External anchoring is outside the MVP scope.
