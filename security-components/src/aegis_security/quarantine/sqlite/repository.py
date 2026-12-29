"""Repository di quarantena basato su SQLite e sulla sola libreria standard Python."""

from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import re
from dataclasses import dataclass
from typing import Iterator

from aegis_security.contracts import (
    ApprovalContext,
    ApprovalStatus,
    Fingerprint,
    QuarantineKey,
    QuarantineRequest,
)
from aegis_security.contracts.protocols import QuarantineRepository


SCHEMA_VERSION = 1
_REQUIRED_COLUMNS = {
    "approval_id",
    "server_id",
    "tool_id",
    "fingerprint",
    "status",
    "requested_by",
    "requested_at",
    "activated_by",
    "activated_at",
}
_CREATE_APPROVALS_SQL = """
CREATE TABLE approvals (
    approval_id TEXT PRIMARY KEY NOT NULL,
    server_id TEXT NOT NULL CHECK (length(trim(server_id)) > 0),
    tool_id TEXT NOT NULL CHECK (length(trim(tool_id)) > 0),
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active')),
    requested_by TEXT NOT NULL CHECK (length(trim(requested_by)) > 0),
    requested_at TEXT NOT NULL,
    activated_by TEXT,
    activated_at TEXT,
    UNIQUE (server_id, tool_id, fingerprint),
    CHECK ((status = 'pending' AND activated_by IS NULL AND activated_at IS NULL)
        OR (status = 'active' AND activated_by IS NOT NULL AND activated_at IS NOT NULL))
)
"""


class QuarantineError(Exception):
    """Classe base degli errori del repository di quarantena."""


class QuarantineStorageError(QuarantineError):
    """SQLite non ha potuto completare in sicurezza un'operazione."""


class InvalidQuarantineDatabaseError(QuarantineStorageError):
    """Lo schema del database o i dati di approvazione persistiti non sono validi."""


class UnsupportedSchemaVersionError(InvalidQuarantineDatabaseError):
    """Il database usa una versione dello schema più recente o non supportata."""


class QuarantineApprovalNotFound(QuarantineError):
    """Non esiste una richiesta con l'identificativo specificato."""


class InvalidApprovalTransition(QuarantineError):
    """La transizione di stato richiesta per l'approvazione non è consentita."""


@dataclass(frozen=True, slots=True)
class ActivationMetadata:
    """Metadati interni al repository non esposti dal contratto condiviso QuarantineRequest."""

    activated_by: str
    activated_at: datetime


@contextmanager
def _transaction(connection: sqlite3.Connection) -> Iterator[None]:
    """Gestisce una transazione immediata e la annulla se il blocco fallisce."""
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield
        connection.commit()
    except BaseException:
        connection.rollback()
        raise


def _utc_now() -> datetime:
    """Restituisce l'istante corrente con timezone UTC."""
    return datetime.now(timezone.utc)


def _format_datetime(value: datetime) -> str:
    """Serializza un datetime aware in formato UTC ISO 8601."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("database timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_datetime(value: str) -> datetime:
    """Converte una stringa ISO 8601 persistita in datetime UTC aware."""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise InvalidQuarantineDatabaseError(f"invalid stored UTC timestamp {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidQuarantineDatabaseError("stored timestamp is not timezone-aware")
    return parsed.astimezone(timezone.utc)


class SQLiteQuarantineRepository(QuarantineRepository):
    """Repository persistente che implementa la porta condivisa di quarantena.

    Ogni operazione apre una connessione dedicata. Le transazioni SQLite e i
    lock del database serializzano i writer concorrenti anche tra processi.
    """

    def __init__(self, path: str | Path, *, busy_timeout_ms: int = 5000):
        """Valida il timeout, prepara la directory, inizializza il database e controlla lo schema."""
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int) or busy_timeout_ms <= 0:
            raise ValueError("busy_timeout_ms must be a positive integer")
        self._path = Path(path).expanduser().resolve()
        self._busy_timeout_ms = busy_timeout_ms
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise QuarantineStorageError(f"cannot create quarantine database directory: {exc}") from exc
        self._initialize()

    @property
    def path(self) -> Path:
        """Restituisce il percorso assoluto del database."""
        return self._path

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Apre una connessione SQLite e converte gli errori del driver in errori di dominio."""
        try:
            connection = sqlite3.connect(
                self._path,
                timeout=self._busy_timeout_ms / 1000,
                isolation_level=None,
            )
        except sqlite3.Error as exc:
            raise QuarantineStorageError(f"cannot open quarantine database: {exc}") from exc
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
            connection.execute("PRAGMA synchronous = FULL")
            yield connection
        except (QuarantineError, ValueError):
            raise
        except sqlite3.Error as exc:
            raise QuarantineStorageError(f"quarantine database operation failed: {exc}") from exc
        finally:
            try:
                connection.close()
            except sqlite3.Error as exc:
                raise QuarantineStorageError(f"cannot close quarantine database: {exc}") from exc

    def _initialize(self) -> None:
        """Inizializza il database in transazione e verifica versione e schema."""
        try:
            with self._connection() as connection:
                mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()[0]
                if str(mode).lower() != "wal":
                    raise QuarantineStorageError(f"SQLite refused WAL mode (reported {mode!r})")
                with _transaction(connection):
                    version = connection.execute("PRAGMA user_version").fetchone()[0]
                    if version > SCHEMA_VERSION:
                        raise UnsupportedSchemaVersionError(
                            f"database schema version {version} is newer than supported version {SCHEMA_VERSION}"
                        )
                    if version < 0:
                        raise InvalidQuarantineDatabaseError(f"invalid database schema version {version}")
                    if version == 0:
                        connection.execute(_CREATE_APPROVALS_SQL)
                        connection.execute(
                            "CREATE INDEX approvals_status_requested_at "
                            "ON approvals(status, requested_at, approval_id)"
                        )
                        connection.execute(
                            "CREATE INDEX approvals_by_tool "
                            "ON approvals(server_id, tool_id, status)"
                        )
                        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                self._validate_schema(connection)
        except (UnsupportedSchemaVersionError, InvalidQuarantineDatabaseError):
            raise
        except QuarantineStorageError:
            raise
        except sqlite3.DatabaseError as exc:
            raise InvalidQuarantineDatabaseError(f"invalid quarantine database: {exc}") from exc

    @staticmethod
    def _validate_schema(connection: sqlite3.Connection) -> None:
        """Controlla integrità, colonne, vincoli e indici richiesti dallo schema."""
        check = connection.execute("PRAGMA quick_check").fetchone()
        if check is None or check[0] != "ok":
            raise InvalidQuarantineDatabaseError("SQLite quick_check reported database corruption")

        columns = connection.execute("PRAGMA table_info(approvals)").fetchall()
        if not columns or {row["name"] for row in columns} != _REQUIRED_COLUMNS:
            raise InvalidQuarantineDatabaseError("approvals table is missing or has an unsupported column set")
        primary_keys = [row["name"] for row in columns if row["pk"]]
        if primary_keys != ["approval_id"]:
            raise InvalidQuarantineDatabaseError("approvals.approval_id must be the primary key")

        table_sql_row = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'approvals'"
        ).fetchone()
        compact_sql = re.sub(r"\s+", "", table_sql_row["sql"].lower()) if table_sql_row else ""
        required_constraints = (
            "check(statusin('pending','active'))",
            "check((status='pending'andactivated_byisnullandactivated_atisnull)"
            "or(status='active'andactivated_byisnotnullandactivated_atisnotnull))",
        )
        if not all(constraint in compact_sql for constraint in required_constraints):
            raise InvalidQuarantineDatabaseError("approvals table is missing required status constraints")

        unique_tuple_found = False
        for index in connection.execute("PRAGMA index_list(approvals)").fetchall():
            if not index["unique"]:
                continue
            index_name = str(index["name"]).replace('"', '""')
            indexed_columns = [
                row["name"]
                for row in connection.execute(f'PRAGMA index_info("{index_name}")').fetchall()
            ]
            if indexed_columns == ["server_id", "tool_id", "fingerprint"]:
                unique_tuple_found = True
                break
        if not unique_tuple_found:
            raise InvalidQuarantineDatabaseError("approvals lacks UNIQUE(server_id, tool_id, fingerprint)")

    @staticmethod
    def _row_to_request(row: sqlite3.Row) -> QuarantineRequest:
        """Converte una riga SQLite nel modello condiviso di richiesta."""
        try:
            status = ApprovalStatus(row["status"])
            key = QuarantineKey(
                server_id=row["server_id"],
                tool_id=row["tool_id"],
                fingerprint=Fingerprint(row["fingerprint"]),
            )
            return QuarantineRequest(
                approval_id=row["approval_id"],
                key=key,
                status=status,
                requested_by=row["requested_by"],
                requested_at=_parse_datetime(row["requested_at"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidQuarantineDatabaseError(f"invalid approval row: {exc}") from exc

    @staticmethod
    def _validate_key(key: QuarantineKey) -> None:
        """Verifica che la chiave contenga identità e fingerprint validi."""
        if not isinstance(key, QuarantineKey):
            raise TypeError("key must be a contracts.QuarantineKey")
        if not isinstance(key.server_id, str) or not key.server_id.strip():
            raise ValueError("key.server_id must be a non-empty string")
        if not isinstance(key.tool_id, str) or not key.tool_id.strip():
            raise ValueError("key.tool_id must be a non-empty string")
        if not isinstance(key.fingerprint, Fingerprint):
            raise TypeError("key.fingerprint must be a contracts.Fingerprint")

    def create_pending(self, key: QuarantineKey, requested_by: str) -> QuarantineRequest:
        """Crea una richiesta pending o recupera quella della stessa chiave.

        La transazione ``BEGIN IMMEDIATE`` e il vincolo univoco rendono
        l'operazione idempotente anche tra processi concorrenti.

        Args:
            key: Identità esatta server, tool e fingerprint.
            requested_by: Attribuzione del componente richiedente.

        Returns:
            La richiesta esistente o quella appena persistita.

        Raises:
            TypeError: Se la chiave non è un ``QuarantineKey``.
            ValueError: Se chiave o attribuzione sono vuote.
            QuarantineStorageError: Se SQLite non completa l'operazione.
        """
        self._validate_key(key)
        if not isinstance(requested_by, str) or not requested_by.strip():
            raise ValueError("requested_by must be a non-empty string")
        with self._connection() as connection:
            with _transaction(connection):
                row = connection.execute(
                    "SELECT * FROM approvals WHERE server_id = ? AND tool_id = ? AND fingerprint = ?",
                    (key.server_id, key.tool_id, key.fingerprint.value),
                ).fetchone()
                if row is None:
                    approval_id = str(uuid.uuid4())
                    requested_at = _format_datetime(_utc_now())
                    connection.execute(
                        "INSERT INTO approvals "
                        "(approval_id, server_id, tool_id, fingerprint, status, requested_by, requested_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            approval_id,
                            key.server_id,
                            key.tool_id,
                            key.fingerprint.value,
                            ApprovalStatus.PENDING.value,
                            requested_by,
                            requested_at,
                        ),
                    )
                    row = connection.execute(
                        "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                    ).fetchone()
                return self._row_to_request(row)

    def get_active(self, key: QuarantineKey) -> QuarantineRequest | None:
        """Cerca l'approvazione attiva per la chiave completa.

        Args:
            key: Identità esatta della richiesta da cercare.

        Returns:
            Richiesta attiva oppure ``None`` se non esiste.
        """
        self._validate_key(key)
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE server_id = ? AND tool_id = ? "
                "AND fingerprint = ? AND status = ?",
                (key.server_id, key.tool_id, key.fingerprint.value, ApprovalStatus.ACTIVE.value),
            ).fetchone()
            return self._row_to_request(row) if row is not None else None

    def get_context(self, server_id: str, tool_id: str, fingerprint: Fingerprint) -> ApprovalContext:
        """Restituisce il contesto della sola tupla server/tool/fingerprint.

        Args:
            server_id: Identità del server MCP.
            tool_id: Identità del tool nel server.
            fingerprint: Impronta esatta del descrittore corrente.

        Returns:
            Contesto ACTIVE, PENDING o NONE coerente con la riga trovata.
        """
        if not isinstance(server_id, str) or not server_id.strip():
            raise ValueError("server_id must be a non-empty string")
        if not isinstance(tool_id, str) or not tool_id.strip():
            raise ValueError("tool_id must be a non-empty string")
        if not isinstance(fingerprint, Fingerprint):
            raise TypeError("fingerprint must be a contracts.Fingerprint")
        key = QuarantineKey(server_id, tool_id, fingerprint)
        with self._connection() as connection:
            row = connection.execute(
                "SELECT approval_id, status FROM approvals "
                "WHERE server_id = ? AND tool_id = ? AND fingerprint = ?",
                (key.server_id, key.tool_id, key.fingerprint.value),
            ).fetchone()
        if row is None:
            return ApprovalContext(False, ApprovalStatus.NONE)
        try:
            status = ApprovalStatus(row["status"])
        except ValueError as exc:
            raise InvalidQuarantineDatabaseError(
                f"unsupported stored approval status {row['status']!r}"
            ) from exc
        if status is ApprovalStatus.ACTIVE:
            return ApprovalContext(True, ApprovalStatus.ACTIVE, row["approval_id"])
        if status is ApprovalStatus.PENDING:
            return ApprovalContext(False, ApprovalStatus.PENDING, row["approval_id"])
        raise InvalidQuarantineDatabaseError(f"unsupported stored approval status {status!r}")

    def get_by_id(self, approval_id: str) -> QuarantineRequest | None:
        """Recupera una richiesta per identificativo, se presente.

        Args:
            approval_id: Identificativo persistito della richiesta.

        Returns:
            La richiesta trovata oppure ``None``.
        """
        return self.get(approval_id)

    def get_activation_metadata(self, approval_id: str) -> ActivationMetadata | None:
        """Legge attore e timestamp dell'attivazione, se già commessa.

        Args:
            approval_id: Identificativo della richiesta.

        Returns:
            Metadati per una richiesta ACTIVE, altrimenti ``None``.

        Raises:
            ValueError: Se l'identificativo è vuoto.
            InvalidQuarantineDatabaseError: Se la riga ACTIVE è incompleta.
        """
        if not isinstance(approval_id, str) or not approval_id:
            raise ValueError("approval_id must be a non-empty string")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT status, activated_by, activated_at FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None or row["status"] != ApprovalStatus.ACTIVE.value:
            return None
        if not row["activated_by"] or not row["activated_at"]:
            raise InvalidQuarantineDatabaseError("active approval is missing activation metadata")
        return ActivationMetadata(row["activated_by"], _parse_datetime(row["activated_at"]))

    def get(self, approval_id: str) -> QuarantineRequest | None:
        """Recupera una richiesta tramite il suo identificativo.

        Args:
            approval_id: Identificativo persistito della richiesta.

        Returns:
            La richiesta trovata oppure ``None``.
        """
        if not isinstance(approval_id, str) or not approval_id:
            raise ValueError("approval_id must be a non-empty string")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_request(row) if row is not None else None

    def list_approvals(
        self, status: ApprovalStatus | None = None
    ) -> tuple[QuarantineRequest, ...]:
        """Elenca le richieste, con filtro facoltativo per stato persistito.

        Args:
            status: Stato PENDING o ACTIVE; ``None`` seleziona tutti gli stati.

        Returns:
            Tuple ordinata per data di richiesta e identificativo.

        Raises:
            ValueError: Se viene richiesto NONE, che non è uno stato persistito.
            TypeError: Se il filtro non è un ``ApprovalStatus``.
        """
        if status is ApprovalStatus.NONE:
            raise ValueError("NONE is a lookup context, not a persisted approval status")
        if status is not None and not isinstance(status, ApprovalStatus):
            raise TypeError("status must be an ApprovalStatus or None")
        with self._connection() as connection:
            if status is None:
                rows = connection.execute(
                    "SELECT * FROM approvals ORDER BY requested_at, approval_id"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY requested_at, approval_id",
                    (status.value,),
                ).fetchall()
            return tuple(self._row_to_request(row) for row in rows)

    def activate(self, approval_id: str, activated_by: str) -> QuarantineRequest:
        """Transita atomicamente una richiesta da PENDING ad ACTIVE.

        Args:
            approval_id: Identificativo della richiesta da attivare.
            activated_by: Attribuzione dell'amministratore.

        Returns:
            Richiesta ACTIVE con metadati di attivazione persistiti.

        Raises:
            QuarantineApprovalNotFound: Se la richiesta non esiste.
            InvalidApprovalTransition: Se non è nello stato PENDING.
            QuarantineStorageError: Se la transazione SQLite fallisce.
        """
        if not isinstance(approval_id, str) or not approval_id:
            raise ValueError("approval_id must be a non-empty string")
        if not isinstance(activated_by, str) or not activated_by.strip():
            raise ValueError("activated_by must be a non-empty string")
        with self._connection() as connection:
            with _transaction(connection):
                row = connection.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                if row is None:
                    raise QuarantineApprovalNotFound(approval_id)
                if row["status"] != ApprovalStatus.PENDING.value:
                    raise InvalidApprovalTransition(
                        f"cannot activate approval {approval_id!r} from status {row['status']!r}"
                    )
                activated_at = _format_datetime(_utc_now())
                cursor = connection.execute(
                    "UPDATE approvals SET status = ?, activated_by = ?, activated_at = ? "
                    "WHERE approval_id = ? AND status = ?",
                    (
                        ApprovalStatus.ACTIVE.value,
                        activated_by,
                        activated_at,
                        approval_id,
                        ApprovalStatus.PENDING.value,
                    ),
                )
                if cursor.rowcount != 1:
                    raise InvalidApprovalTransition(f"approval {approval_id!r} is no longer pending")
                updated = connection.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                return self._row_to_request(updated)
