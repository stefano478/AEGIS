"""Normalizzazione deterministica per le descrizioni dei tool MCP.

Modulo riutilizzabile sia nella preparazione offline del dataset sia
durante l'inferenza a runtime nel Detection Service di AEGIS.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
import unicodedata

# =====================================================================
# Costanti caratteri speciali
# =====================================================================

# Caratteri di controllo bidirezionali usati in attacchi di spoofing (es. Trojan Source).
BIDI_CHARS: frozenset[str] = frozenset(
    {
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
    }
)

# Caratteri invisibili o a larghezza zero usati per spezzare token ed eludere controlli.
INVISIBLE_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\u00ad",  # SOFT HYPHEN
    }
)

# =====================================================================
# Pattern di normalizzazione e sentinelle
# =====================================================================

_MISSING_SENTINELS = frozenset({"", "none", "null", "n/a"})
_LITERAL_CRLF_RE = re.compile(r"\\r\\n")
_LITERAL_LF_RE = re.compile(r"\\n")
_LITERAL_TAB_RE = re.compile(r"\\t")
_HORIZONTAL_WS_RE = re.compile(r"[^\S\n]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")


# =====================================================================
# Modelli risultato
# =====================================================================


@dataclass(frozen=True, slots=True)
class NormalizationResult:
    """Risultato strutturato della normalizzazione deterministica."""

    description_raw: str
    description_normalized: str
    is_missing_or_empty: bool
    had_literal_newlines: bool
    had_invisible_chars: bool
    invisible_chars_count: int
    had_bidi_chars: bool
    bidi_chars_count: int
    unicode_changed: bool

    def to_quality_dict(self) -> dict[str, bool | int]:
        """Restituisce i flag diagnostici di normalizzazione per i metadati di qualità."""
        return {
            "had_literal_newlines": self.had_literal_newlines,
            "had_invisible_chars": self.had_invisible_chars,
            "invisible_chars_count": self.invisible_chars_count,
            "had_bidi_chars": self.had_bidi_chars,
            "bidi_chars_count": self.bidi_chars_count,
            "unicode_changed": self.unicode_changed,
        }

    def to_dict(self) -> dict[str, object]:
        """Serializza l'intero risultato in un dizionario."""
        return asdict(self)


# =====================================================================
# Funzioni helper interne
# =====================================================================


def _decode_literal_escapes(raw: str) -> tuple[str, bool]:
    """Converte sequenze escape letterali comuni nei prompt serializzati."""
    had_literal_newlines = ("\\n" in raw) or ("\\r\\n" in raw)
    text = _LITERAL_CRLF_RE.sub("\n", raw)
    text = _LITERAL_LF_RE.sub("\n", text)
    text = _LITERAL_TAB_RE.sub(" ", text)
    return text, had_literal_newlines


def _normalize_whitespace(text: str) -> str:
    """Normalizza fine riga e spazi multipli preservando i paragrafi."""
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [_HORIZONTAL_WS_RE.sub(" ", line).strip() for line in unified.split("\n")]
    collapsed = "\n".join(lines)
    return _MULTI_NL_RE.sub("\n\n", collapsed).strip()


# =====================================================================
# Funzione pubblica
# =====================================================================


def normalize_description(raw_text: str | None) -> NormalizationResult:
    """Normalizza una descrizione MCP in modo deterministico preservando i segnali di attacco.

    Fasi eseguite:
    1. Conservazione del testo originale in description_raw.
    2. Conversione delle sequenze letterali \\n, \\r\\n e \\t.
    3. Normalizzazione Unicode NFKC.
    4. Rilevamento e conteggio dei caratteri invisibili e bidirezionali.
    5. Normalizzazione di fine riga e spazi.
    6. Marcatura delle descrizioni mancanti, vuote o sentinella.
    """
    raw = "" if raw_text is None else str(raw_text)

    text, had_literal_newlines = _decode_literal_escapes(raw)

    nfkc = unicodedata.normalize("NFKC", text)
    unicode_changed = nfkc != text
    text = nfkc

    invisible_count = sum(1 for ch in text if ch in INVISIBLE_CHARS)
    bidi_count = sum(1 for ch in text if ch in BIDI_CHARS)
    if invisible_count > 0:
        # Rimuove gli zero-width solo dopo averne registrato la presenza nei flag.
        text = "".join(ch for ch in text if ch not in INVISIBLE_CHARS)

    text = _normalize_whitespace(text)

    is_missing = text.lower() in _MISSING_SENTINELS
    normalized = "" if is_missing else text

    return NormalizationResult(
        description_raw=raw,
        description_normalized=normalized,
        is_missing_or_empty=is_missing,
        had_literal_newlines=had_literal_newlines,
        had_invisible_chars=invisible_count > 0,
        invisible_chars_count=invisible_count,
        had_bidi_chars=bidi_count > 0,
        bidi_chars_count=bidi_count,
        unicode_changed=unicode_changed,
    )
