"""Deterministic normalization for MCP tool descriptions.

Designed for reuse both during offline dataset preparation and runtime
inference in the AEGIS Detection Service.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
import unicodedata

# Bidirectional control characters commonly abused in Trojan Source / spoofing attacks.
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

# Zero-width / invisible characters used to split tokens or evade naive matching.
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

_MISSING_SENTINELS = frozenset({"", "none", "null", "n/a"})
_LITERAL_CRLF_RE = re.compile(r"\\r\\n")
_LITERAL_LF_RE = re.compile(r"\\n")
_LITERAL_TAB_RE = re.compile(r"\\t")
_HORIZONTAL_WS_RE = re.compile(r"[^\S\n]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")


@dataclass(frozen=True, slots=True)
class NormalizationResult:
    """Output of deterministic description normalization."""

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
        """Return normalization diagnostics for dataset quality metadata."""
        return {
            "had_literal_newlines": self.had_literal_newlines,
            "had_invisible_chars": self.had_invisible_chars,
            "invisible_chars_count": self.invisible_chars_count,
            "had_bidi_chars": self.had_bidi_chars,
            "bidi_chars_count": self.bidi_chars_count,
            "unicode_changed": self.unicode_changed,
        }

    def to_dict(self) -> dict[str, object]:
        """Serialize full result to dictionary."""
        return asdict(self)


def normalize_description(raw_text: str | None) -> NormalizationResult:
    """Normalize an MCP tool description deterministically without erasing attack signals.

    Steps:
    1. Preserve raw_text verbatim in description_raw.
    2. Convert literal escaped newline/tab sequences (e.g. '\\n') to real characters.
    3. Apply Unicode NFKC normalization.
    4. Detect and count bidirectional and invisible characters; strip invisible
       zero-width characters from normalized text while preserving detection flags.
    5. Normalize line endings and collapse redundant whitespace.
    6. Flag missing/empty/'None' descriptions.
    """
    raw = "" if raw_text is None else str(raw_text)

    # 1. Detect literal escape sequences commonly found in serialized prompts.
    had_literal_newlines = ("\\n" in raw) or ("\\r\\n" in raw)
    text = _LITERAL_CRLF_RE.sub("\n", raw)
    text = _LITERAL_LF_RE.sub("\n", text)
    text = _LITERAL_TAB_RE.sub(" ", text)

    # 2. Unicode NFKC normalization (canonicalizes compatibility characters).
    nfkc = unicodedata.normalize("NFKC", text)
    unicode_changed = nfkc != text
    text = nfkc

    # 3. Detect invisible and bidirectional characters before stripping zero-width noise.
    invisible_count = sum(1 for ch in text if ch in INVISIBLE_CHARS)
    bidi_count = sum(1 for ch in text if ch in BIDI_CHARS)

    if invisible_count > 0:
        text = "".join(ch for ch in text if ch not in INVISIBLE_CHARS)

    # 4. Normalize line endings and whitespace while keeping paragraph structure.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [_HORIZONTAL_WS_RE.sub(" ", line).strip() for line in text.split("\n")]
    text = "\n".join(lines)
    text = _MULTI_NL_RE.sub("\n\n", text).strip()

    # 5. Identify missing or sentinel-only descriptions.
    is_missing = text.lower() in _MISSING_SENTINELS
    if is_missing:
        normalized = ""
    else:
        normalized = text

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
