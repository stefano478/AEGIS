"""Test unitari del formato JSONL, della catena hash, della durabilità e dei lock concorrenti."""

import json
import multiprocessing
import queue
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import rfc8785

from aegis_security.audit.jsonl import (
    AuditIntegrityError,
    AuditUnavailableError,
    AuditWriteError,
    JSONLAuditWriter,
    verify_archive,
)
from aegis_security.audit.jsonl.verifier import GENESIS_HASH
from aegis_security.contracts import AuditEvent, AuditEventType, Decision


def _process_writer(path: str, process_number: int, count: int, errors) -> None:
    try:
        writer = JSONLAuditWriter(path)
        for index in range(count):
            writer.record(_event(f"process-{process_number}-{index}"))
        errors.put(None)
    except BaseException as exc:  # report child failure to the parent test
        errors.put(repr(exc))


def _event(event_id: str) -> AuditEvent:
    return AuditEvent(
        event_id=event_id,
        timestamp=datetime(2026, 12, 17, 10, 15, 30, 123456, tzinfo=timezone.utc),
        event_type=AuditEventType.TOOL_DECISION,
        actor_id="test-suite",
        server_id="server-a",
        tool_id="tool-a",
        decision=Decision.DENY,
        policy_id="aegis.tool_access",
        policy_version="1",
    )


class JSONLAuditTests(unittest.TestCase):
    """Verifica formato, integrità, durabilità e concorrenza della catena audit."""
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = Path(self.temp_dir.name) / "audit.jsonl"

    def tearDown(self):
        self.temp_dir.cleanup()

    def _records(self):
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()]

    def _replace_record(self, line_number, mutate):
        records = self._records()
        mutate(records[line_number])
        self.path.write_bytes(b"".join(rfc8785.dumps(record) + b"\n" for record in records))

    def test_empty_archive_is_valid(self):
        self.path.touch()
        result = verify_archive(self.path)
        self.assertTrue(result.valid)
        self.assertEqual(result.records_verified, 0)
        self.assertEqual(result.last_sequence, 0)
        self.assertEqual(result.last_hash, GENESIS_HASH)

    def test_audit_event_rejects_naive_timestamp(self):
        with self.assertRaises(ValueError):
            AuditEvent(
                event_id="naive-time",
                timestamp=datetime(2026, 12, 17, 10, 15, 30),
                event_type=AuditEventType.TOOL_DECISION,
                actor_id="test-suite",
            )

    def test_missing_archive_is_a_valid_empty_archive(self):
        result = verify_archive(self.path)
        self.assertTrue(result.valid)
        self.assertEqual(result.records_verified, 0)

    def test_first_event_uses_genesis_and_sequence_one(self):
        # La prima riga collega la catena al valore genesis convenuto.
        JSONLAuditWriter(self.path).record(_event("one"))
        record = self._records()[0]
        self.assertEqual(record["sequence"], 1)
        self.assertEqual(record["previous_hash"], GENESIS_HASH)
        self.assertRegex(record["event_hash"], r"^[0-9a-f]{64}$")
        self.assertNotIn("sha256:", record["event_hash"])
        self.assertTrue(self.path.with_name(self.path.name + ".lock").exists())

    def test_two_events_form_a_valid_chain(self):
        writer = JSONLAuditWriter(self.path)
        writer.record(_event("one"))
        writer.record(_event("two"))
        first, second = self._records()
        self.assertEqual([first["sequence"], second["sequence"]], [1, 2])
        self.assertEqual(second["previous_hash"], first["event_hash"])
        self.assertTrue(verify_archive(self.path).valid)

    def test_verifies_after_reopening_writer(self):
        JSONLAuditWriter(self.path).record(_event("one"))
        reopened = JSONLAuditWriter(self.path)
        reopened.record(_event("two"))
        result = verify_archive(self.path)
        self.assertTrue(result.valid)
        self.assertEqual(result.records_verified, 2)

    def test_event_content_modification_is_detected(self):
        writer = JSONLAuditWriter(self.path)
        writer.record(_event("one"))
        self._replace_record(0, lambda record: record["event"].update(actor_id="tampered"))
        result = verify_archive(self.path)
        self.assertFalse(result.valid)
        self.assertEqual(result.issue.code, "hash_mismatch")

    def test_event_hash_modification_is_detected(self):
        JSONLAuditWriter(self.path).record(_event("one"))
        self._replace_record(0, lambda record: record.update(event_hash="f" * 64))
        self.assertEqual(verify_archive(self.path).issue.code, "hash_mismatch")

    def test_previous_hash_modification_is_detected(self):
        writer = JSONLAuditWriter(self.path)
        writer.record(_event("one"))
        writer.record(_event("two"))
        self._replace_record(1, lambda record: record.update(previous_hash="f" * 64))
        self.assertEqual(verify_archive(self.path).issue.code, "chain_mismatch")

    def test_nonconsecutive_sequence_is_detected(self):
        writer = JSONLAuditWriter(self.path)
        writer.record(_event("one"))
        writer.record(_event("two"))
        self._replace_record(1, lambda record: record.update(sequence=3))
        self.assertEqual(verify_archive(self.path).issue.code, "invalid_sequence")

    def test_missing_record_in_chain_is_detected(self):
        writer = JSONLAuditWriter(self.path)
        for event_id in ("one", "two", "three"):
            writer.record(_event(event_id))
        records = self._records()
        del records[1]
        self.path.write_bytes(b"".join(rfc8785.dumps(record) + b"\n" for record in records))
        result = verify_archive(self.path)
        self.assertFalse(result.valid)
        self.assertIn(result.issue.code, {"invalid_sequence", "chain_mismatch"})

    def test_malformed_json_is_detected(self):
        self.path.write_bytes(b"{not-json}\n")
        result = verify_archive(self.path)
        self.assertFalse(result.valid)
        self.assertEqual(result.issue.code, "malformed_json")

    def test_truncated_last_line_is_detected(self):
        JSONLAuditWriter(self.path).record(_event("one"))
        self.path.write_bytes(self.path.read_bytes().rstrip(b"\n"))
        self.assertEqual(verify_archive(self.path).issue.code, "incomplete_line")

    def test_unsupported_format_version_is_detected(self):
        JSONLAuditWriter(self.path).record(_event("one"))
        self._replace_record(0, lambda record: record.update(format_version=2))
        self.assertEqual(verify_archive(self.path).issue.code, "unsupported_version")

    def test_corrupt_archive_prevents_writer_open(self):
        self.path.write_bytes(b"corrupt\n")
        with self.assertRaises(AuditIntegrityError):
            JSONLAuditWriter(self.path)

    def _assert_append_stage_failure_poisons_writer(self, stage):
        writer = JSONLAuditWriter(self.path)
        path_open = Path.open

        class FailingArchive:
            """File simulato che solleva errori nelle diverse fasi di scrittura."""
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def write(self, data):
                if stage == "write":
                    raise OSError("simulated write failure")
                return len(data)

            def flush(self):
                if stage == "flush":
                    raise OSError("simulated flush failure")

            def fileno(self):
                return 1

        def fail_append(path, mode="r", *args, **kwargs):
            if mode == "ab":
                return FailingArchive()
            return path_open(path, mode, *args, **kwargs)

        with patch.object(Path, "open", fail_append):
            with self.assertRaises(AuditWriteError):
                writer.record(_event("one"))
        with self.assertRaises(AuditUnavailableError):
            writer.record(_event("two"))

    def test_write_error_poisons_writer(self):
        self._assert_append_stage_failure_poisons_writer("write")

    def test_flush_error_poisons_writer(self):
        self._assert_append_stage_failure_poisons_writer("flush")

    def test_fsync_error_poisons_writer(self):
        writer = JSONLAuditWriter(self.path)
        with patch("aegis_security.audit.jsonl.writer.os.fsync", side_effect=OSError("simulated fsync failure")):
            with self.assertRaises(AuditWriteError):
                writer.record(_event("one"))
        with self.assertRaises(AuditUnavailableError):
            writer.record(_event("two"))
        reopened = JSONLAuditWriter(self.path)
        self.assertEqual(verify_archive(self.path).records_verified, 1)
        reopened.record(_event("two"))
        self.assertTrue(verify_archive(self.path).valid)

    def test_partial_append_poisons_writer_and_reopen_does_not_repair(self):
        # La riapertura verifica i byte presenti e non tronca né corregge l'archivio.
        writer = JSONLAuditWriter(self.path)
        path_open = Path.open

        class PartialArchive:
            """File simulato che lascia un append incompleto per testare il fail-closed."""
            def __init__(self, path):
                self.archive = path_open(path, "ab")

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                self.archive.close()
                return False

            def write(self, data):
                self.archive.write(data[:17])
                self.archive.flush()
                raise OSError("simulated partial append")

            def flush(self):
                self.archive.flush()

            def fileno(self):
                return self.archive.fileno()

        def partial_open(path, mode="r", *args, **kwargs):
            if mode == "ab":
                return PartialArchive(path)
            return path_open(path, mode, *args, **kwargs)

        with patch.object(Path, "open", partial_open):
            with self.assertRaises(AuditWriteError):
                writer.record(_event("partial"))
        partial_bytes = self.path.read_bytes()
        self.assertEqual(len(partial_bytes), 17)
        with self.assertRaises(AuditUnavailableError):
            writer.record(_event("must-not-write"))
        with self.assertRaises(AuditIntegrityError):
            JSONLAuditWriter(self.path)
        self.assertEqual(self.path.read_bytes(), partial_bytes)

    def test_threads_share_sequence_and_chain(self):
        writer = JSONLAuditWriter(self.path)
        thread_count = 8
        events_per_thread = 12
        errors = []

        def write_events(thread_number):
            try:
                for index in range(events_per_thread):
                    writer.record(_event(f"thread-{thread_number}-{index}"))
            except BaseException as exc:
                errors.append(exc)

        import threading

        threads = [threading.Thread(target=write_events, args=(i,)) for i in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        result = verify_archive(self.path)
        self.assertTrue(result.valid, result.issue)
        self.assertEqual(result.records_verified, thread_count * events_per_thread)

    def test_distinct_writer_instances_share_thread_and_process_locking(self):
        # Due istanze separate non devono assegnare la stessa sequenza.
        writers = (JSONLAuditWriter(self.path), JSONLAuditWriter(self.path))
        events_per_writer = 10
        errors = []

        def write_events(writer_number):
            try:
                writer = writers[writer_number]
                for index in range(events_per_writer):
                    writer.record(_event(f"writer-{writer_number}-{index}"))
            except BaseException as exc:
                errors.append(exc)

        import threading

        threads = [threading.Thread(target=write_events, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        result = verify_archive(self.path)
        self.assertEqual(errors, [])
        self.assertTrue(result.valid, result.issue)
        self.assertEqual(result.records_verified, 2 * events_per_writer)
        self.assertEqual([record["sequence"] for record in self._records()], list(range(1, 21)))

    def test_processes_share_sequence_and_chain(self):
        process_count = 4
        events_per_process = 8
        context = multiprocessing.get_context("spawn")
        errors = context.Queue()
        processes = [
            context.Process(target=_process_writer, args=(str(self.path), i, events_per_process, errors))
            for i in range(process_count)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(20)
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join()

        self.assertTrue(all(process.exitcode == 0 for process in processes), [p.exitcode for p in processes])
        reports = [errors.get(timeout=2) for _ in processes]
        self.assertEqual(reports, [None] * process_count)
        errors.close()
        errors.join_thread()
        result = verify_archive(self.path)
        self.assertTrue(result.valid, result.issue)
        self.assertEqual(result.records_verified, process_count * events_per_process)
        self.assertEqual([record["sequence"] for record in self._records()], list(range(1, 33)))


if __name__ == "__main__":
    unittest.main()
