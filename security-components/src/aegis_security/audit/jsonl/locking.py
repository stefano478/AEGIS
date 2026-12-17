"""Lock tra thread e processi per il percorso di un archivio JSONL."""

from __future__ import annotations

import fcntl
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


_registry_guard = threading.Lock()
_thread_locks: dict[str, threading.RLock] = {}


def _lock_for(path: Path) -> threading.RLock:
    """Restituisce il lock riutilizzabile associato al percorso assoluto."""
    key = str(path.resolve())
    with _registry_guard:
        return _thread_locks.setdefault(key, threading.RLock())


@contextmanager
def archive_lock(path: Path) -> Iterator[None]:
    """Serializza l'accesso all'archivio tra thread e processi.

    Usa un lock in memoria per i thread e ``fcntl.flock`` sul file laterale
    stabile per i processi. Il lock laterale evita di vincolare l'inode JSONL,
    che strumenti esterni potrebbero sostituire.

    Args:
        path: Percorso dell'archivio da proteggere.

    Yields:
        Il controllo esclusivo dell'archivio fino all'uscita dal contesto.

    Raises:
        OSError: Se il file lock non può essere aperto o acquisito.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + ".lock")
    thread_lock = _lock_for(lock_path)
    with thread_lock:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
