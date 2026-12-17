"""Repository SQLite delle approvazioni legate al fingerprint esatto del descrittore."""

from .repository import (
    ActivationMetadata,
    InvalidApprovalTransition,
    InvalidQuarantineDatabaseError,
    QuarantineApprovalNotFound,
    QuarantineStorageError,
    SQLiteQuarantineRepository,
    UnsupportedSchemaVersionError,
)

__all__ = [
    "ActivationMetadata",
    "InvalidApprovalTransition",
    "InvalidQuarantineDatabaseError",
    "QuarantineApprovalNotFound",
    "QuarantineStorageError",
    "SQLiteQuarantineRepository",
    "UnsupportedSchemaVersionError",
]
