"""Test unitari di schema, transizioni, lookup esatto e concorrenza SQLite."""

import multiprocessing
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from aegis_security.contracts import (
    ApprovalContext,
    ApprovalStatus,
    Fingerprint,
    QuarantineKey,
)
from aegis_security.quarantine.sqlite import (
    InvalidApprovalTransition,
    InvalidQuarantineDatabaseError,
    QuarantineApprovalNotFound,
    QuarantineStorageError,
    SQLiteQuarantineRepository,
    UnsupportedSchemaVersionError,
)


def _process_create_pending(path, server_id, tool_id, fingerprint, admin_id, results):
    try:
        repository = SQLiteQuarantineRepository(path, busy_timeout_ms=10000)
        request = repository.create_pending(
            QuarantineKey(server_id, tool_id, Fingerprint(fingerprint)), admin_id
        )
        results.put((request.approval_id, None))
    except BaseException as exc:
        results.put((None, repr(exc)))


class SQLiteQuarantineTests(unittest.TestCase):
    """Verifica schema, idempotenza, lookup e concorrenza del repository SQLite."""
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = Path(self.temp_dir.name) / "state" / "quarantine.db"
        self.repository = SQLiteQuarantineRepository(self.path)
        self.key = QuarantineKey("server-a", "tool-a", Fingerprint("sha256:" + "a" * 64))

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_initialization_creates_versioned_schema_and_wal(self):
        self.assertTrue(self.path.exists())
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 1)
            self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            columns = {row[1] for row in connection.execute("PRAGMA table_info(approvals)")}
        self.assertEqual(columns, {
            "approval_id", "server_id", "tool_id", "fingerprint", "status",
            "requested_by", "requested_at", "activated_by", "activated_at",
        })

    def test_create_pending_persists_timezone_aware_timestamp(self):
        request = self.repository.create_pending(self.key, "operator-1")
        self.assertEqual(request.status, ApprovalStatus.PENDING)
        self.assertEqual(request.requested_by, "operator-1")
        self.assertIsNotNone(request.requested_at.tzinfo)
        self.assertEqual(request.requested_at.utcoffset().total_seconds(), 0)
        with closing(sqlite3.connect(self.path)) as connection:
            stored = connection.execute(
                "SELECT requested_at FROM approvals WHERE approval_id = ?", (request.approval_id,)
            ).fetchone()[0]
        self.assertTrue(stored.endswith("Z"))

    def test_persistence_survives_repository_reopen(self):
        created = self.repository.create_pending(self.key, "operator-1")
        reopened = SQLiteQuarantineRepository(self.path)
        loaded = reopened.get(created.approval_id)
        self.assertEqual(loaded, created)

    def test_same_tuple_is_idempotent(self):
        # Il vincolo univoco conserva una sola richiesta per la tupla esatta.
        first = self.repository.create_pending(self.key, "operator-1")
        second = self.repository.create_pending(self.key, "operator-2")
        self.assertEqual(first.approval_id, second.approval_id)
        self.assertEqual(second.requested_by, "operator-1")
        self.assertEqual(len(self.repository.list_approvals()), 1)

    def test_active_request_is_not_reset_to_pending(self):
        request = self.repository.create_pending(self.key, "operator-1")
        active = self.repository.activate(request.approval_id, "admin-1")
        repeated = self.repository.create_pending(self.key, "operator-2")
        self.assertEqual(repeated.approval_id, active.approval_id)
        self.assertEqual(repeated.status, ApprovalStatus.ACTIVE)
        self.assertEqual(self.repository.get_context("server-a", "tool-a", self.key.fingerprint),
                         ApprovalContext(True, ApprovalStatus.ACTIVE, request.approval_id))

    def test_server_tool_and_fingerprint_are_all_part_of_the_key(self):
        original = self.repository.create_pending(self.key, "operator-1")
        distinct_keys = (
            QuarantineKey("server-b", "tool-a", self.key.fingerprint),
            QuarantineKey("server-a", "tool-b", self.key.fingerprint),
            QuarantineKey("server-a", "tool-a", Fingerprint("sha256:" + "b" * 64)),
        )
        results = [self.repository.create_pending(key, "operator-1") for key in distinct_keys]
        self.assertEqual(len({original.approval_id, *(item.approval_id for item in results)}), 4)
        self.assertEqual(len(self.repository.list_approvals()), 4)

    def test_get_by_id_and_missing_id(self):
        request = self.repository.create_pending(self.key, "operator-1")
        self.assertEqual(self.repository.get_by_id(request.approval_id), request)
        self.assertIsNone(self.repository.get_by_id("missing"))

    def test_activation_is_pending_to_active_and_metadata_is_persisted(self):
        request = self.repository.create_pending(self.key, "operator-1")
        active = self.repository.activate(request.approval_id, "admin-1")
        self.assertEqual(active.status, ApprovalStatus.ACTIVE)
        with closing(sqlite3.connect(self.path)) as connection:
            row = connection.execute(
                "SELECT activated_by, activated_at, status FROM approvals WHERE approval_id = ?",
                (request.approval_id,),
            ).fetchone()
        self.assertEqual(row[0], "admin-1")
        self.assertTrue(row[1].endswith("Z"))
        self.assertEqual(row[2], "active")

    def test_invalid_activation_transitions_are_rejected(self):
        with self.assertRaises(QuarantineApprovalNotFound):
            self.repository.activate("missing", "admin-1")
        request = self.repository.create_pending(self.key, "operator-1")
        self.repository.activate(request.approval_id, "admin-1")
        with self.assertRaises(InvalidApprovalTransition):
            self.repository.activate(request.approval_id, "admin-2")

    def test_get_context_returns_pending_active_and_none(self):
        pending = self.repository.create_pending(self.key, "operator-1")
        self.assertEqual(
            self.repository.get_context("server-a", "tool-a", self.key.fingerprint),
            ApprovalContext(False, ApprovalStatus.PENDING, pending.approval_id),
        )
        active = self.repository.activate(pending.approval_id, "admin-1")
        self.assertEqual(
            self.repository.get_context("server-a", "tool-a", self.key.fingerprint),
            ApprovalContext(True, ApprovalStatus.ACTIVE, active.approval_id),
        )
        self.assertEqual(
            self.repository.get_context("missing-server", "tool-a", self.key.fingerprint),
            ApprovalContext(False, ApprovalStatus.NONE),
        )

    def test_changed_fingerprint_never_inherits_active_approval(self):
        # Una variazione del descrittore cambia la chiave e invalida l'approvazione.
        request = self.repository.create_pending(self.key, "operator-1")
        self.repository.activate(request.approval_id, "admin-1")
        changed = Fingerprint("sha256:" + "c" * 64)
        self.assertEqual(
            self.repository.get_context("server-a", "tool-a", changed),
            ApprovalContext(False, ApprovalStatus.NONE),
        )
        self.assertIsNone(self.repository.get_active(QuarantineKey("server-a", "tool-a", changed)))

    def test_list_can_filter_by_persisted_status(self):
        pending = self.repository.create_pending(self.key, "operator-1")
        other = QuarantineKey("server-a", "tool-b", self.key.fingerprint)
        self.repository.create_pending(other, "operator-1")
        self.repository.activate(pending.approval_id, "admin-1")
        self.assertEqual(len(self.repository.list_approvals(ApprovalStatus.ACTIVE)), 1)
        self.assertEqual(len(self.repository.list_approvals(ApprovalStatus.PENDING)), 1)
        with self.assertRaises(ValueError):
            self.repository.list_approvals(ApprovalStatus.NONE)

    def test_thread_race_creates_one_request_for_same_tuple(self):
        import threading

        count = 10
        barrier = threading.Barrier(count)
        approval_ids = []
        errors = []

        def create(index):
            try:
                barrier.wait()
                request = self.repository.create_pending(self.key, f"operator-{index}")
                approval_ids.append(request.approval_id)
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=create, args=(index,)) for index in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(15)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(approval_ids), count)
        self.assertEqual(len(set(approval_ids)), 1)
        self.assertEqual(len(self.repository.list_approvals()), 1)

    def test_process_race_creates_one_request_for_same_tuple(self):
        # La serializzazione SQLite deve proteggere anche writer in processi distinti.
        process_count = 4
        context = multiprocessing.get_context("spawn")
        results = context.Queue()
        processes = [
            context.Process(
                target=_process_create_pending,
                args=(str(self.path), self.key.server_id, self.key.tool_id,
                      self.key.fingerprint.value, f"process-admin-{index}", results),
            )
            for index in range(process_count)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(20)
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join()
        self.assertEqual([process.exitcode for process in processes], [0] * process_count)
        reports = [results.get(timeout=3) for _ in processes]
        self.assertEqual([error for _, error in reports], [None] * process_count)
        self.assertEqual(len({approval_id for approval_id, _ in reports}), 1)
        self.assertEqual(len(self.repository.list_approvals()), 1)
        results.close()
        results.join_thread()

    def test_invalid_database_file_is_rejected(self):
        invalid_path = Path(self.temp_dir.name) / "not-a-database.db"
        invalid_path.write_bytes(b"not sqlite")
        with self.assertRaises(QuarantineStorageError):
            SQLiteQuarantineRepository(invalid_path)

    def test_newer_schema_version_is_rejected(self):
        future_path = Path(self.temp_dir.name) / "future.db"
        with closing(sqlite3.connect(future_path)) as connection:
            with connection:
                connection.execute("PRAGMA user_version = 99")
        with self.assertRaises(UnsupportedSchemaVersionError):
            SQLiteQuarantineRepository(future_path)

    def test_invalid_versioned_schema_is_rejected(self):
        bad_path = Path(self.temp_dir.name) / "bad-schema.db"
        with closing(sqlite3.connect(bad_path)) as connection:
            with connection:
                connection.execute("CREATE TABLE approvals (id TEXT PRIMARY KEY)")
                connection.execute("PRAGMA user_version = 1")
        with self.assertRaises(InvalidQuarantineDatabaseError):
            SQLiteQuarantineRepository(bad_path)


if __name__ == "__main__":
    unittest.main()
