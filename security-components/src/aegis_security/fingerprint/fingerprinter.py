"""Calcolo deterministico del fingerprint del descrittore tramite RFC 8785."""

from __future__ import annotations

import hashlib

import rfc8785

from aegis_security.contracts import Descriptor, Fingerprint
from aegis_security.contracts.protocols import Fingerprinter


class FingerprintError(ValueError):
    """Il descrittore non è rappresentabile come JSON canonico JCS."""


def compute_fingerprint(descriptor: Descriptor) -> Fingerprint:
    """Calcola il fingerprint SHA-256 JCS dei sei campi del descrittore.

    Nessun campo viene normalizzato o omesso. JCS ordina le chiavi degli oggetti,
    preserva l'ordine degli array e non modifica i punti di codice Unicode.

    Args:
        descriptor: Descrittore completo da identificare.

    Returns:
        Il fingerprint contrattuale con prefisso ``sha256:``.

    Raises:
        TypeError: Se l'argomento non è un modello ``Descriptor``.
        FingerprintError: Se JCS non può canonicalizzare i dati.
    """
    if not isinstance(descriptor, Descriptor):
        raise TypeError("descriptor must be a contracts.Descriptor")

    document = {
        "server_id": descriptor.server_id,
        "tool_id": descriptor.tool_id,
        "title": descriptor.title,
        "description": descriptor.description,
        "input_schema": descriptor.input_schema,
        "output_schema": descriptor.output_schema,
    }

    try:
        canonical = rfc8785.dumps(document)
    except rfc8785.CanonicalizationError as exc:
        raise FingerprintError(f"descriptor cannot be canonicalized as RFC 8785 JSON: {exc}") from exc

    digest = hashlib.sha256(canonical).hexdigest()
    return Fingerprint(f"sha256:{digest}")


class JCSFingerprinter(Fingerprinter):
    """Implementazione del protocollo contracts.Fingerprinter esistente."""

    def fingerprint(self, descriptor: Descriptor) -> Fingerprint:
        """Calcola l'impronta del descrittore tramite RFC 8785.

        Args:
            descriptor: Descrittore completo da fingerprintare.

        Returns:
            L'impronta SHA-256 conforme al contratto condiviso.

        Raises:
            TypeError: Se il descrittore ha un tipo non supportato.
            FingerprintError: Se la canonicalizzazione JCS fallisce.
        """
        return compute_fingerprint(descriptor)
