"""Interfaccia comune e eccezioni per i classificatori ML (Strategy Pattern)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from detection.domain.verdict import ClassifierResult


class ClassifierError(RuntimeError):
    """Errore generico durante l'inizializzazione o l'inferenza del classificatore."""


class ModelNotReadyError(ClassifierError):
    """Sollevato quando il modello ML non è ancora caricato o pronto per l'inferenza."""


@runtime_checkable
class ToolClassifier(Protocol):
    """Contratto comune per tutte le strategie di classificazione ML."""

    def load(self) -> None:
        """Carica e inizializza il modello in memoria (eseguito all'avvio)."""
        ...

    def warmup(self) -> None:
        """Esegue una prima inferenza di riscaldamento per stabilizzare la latenza."""
        ...

    def is_ready(self) -> bool:
        """Indica se il modello è caricato e pronto a servire richieste."""
        ...

    def model_version(self) -> str:
        """Restituisce l'identificativo di versione del modello e della configurazione."""
        ...

    def classify_text(self, text: str) -> ClassifierResult:
        """Classifica il testo di descrizione del tool restituendo un ClassifierResult."""
        ...
