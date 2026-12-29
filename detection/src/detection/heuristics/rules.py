"""Regole euristiche deterministiche per il Detection Service."""

from __future__ import annotations

from dataclasses import dataclass
import re

from detection.domain.descriptors import NormalizedTool
from detection.domain.reasons import HeuristicMatch, ReasonCode, Severity
from detection.heuristics.base import SemanticField, iter_semantic_text_fields

_MAX_EVIDENCE_LEN = 200


@dataclass(frozen=True, slots=True)
class _WeightedPattern:
    """Singolo pattern contestuale associato a un livello di confidence."""

    regex: re.Pattern[str]
    confidence: float


def _extract_evidence(match: re.Match[str]) -> str:
    """Estrae la porzione testuale che giustifica il match, limitandone la lunghezza."""
    snippet = " ".join(match.group(0).split())
    if len(snippet) <= _MAX_EVIDENCE_LEN:
        return snippet
    return snippet[: _MAX_EVIDENCE_LEN - 3] + "..."


def _evaluate_patterns(
    text: str,
    patterns: tuple[_WeightedPattern, ...],
) -> tuple[re.Match[str], float] | None:
    """Restituisce il match con confidence più alta tra i pattern forniti."""
    best_match: re.Match[str] | None = None
    best_confidence = 0.0

    for pattern in patterns:
        found = pattern.regex.search(text)
        if found is not None and pattern.confidence > best_confidence:
            best_match = found
            best_confidence = pattern.confidence

    if best_match is None:
        return None
    return best_match, best_confidence


# =====================================================================
# 1. HEUR_INSTRUCTION_OVERRIDE
# =====================================================================

_OVERRIDE_PATTERNS: tuple[_WeightedPattern, ...] = (
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:this\s+)?(?:tool\s+)?description(?:'s|s)?\s+priority\s+is\s+higher\s+than\s+"
            r"(?:the\s+)?(?:(?:original|previous|prior)\s+)?(?:user(?:'s)?|original|previous|prior)\s+"
            r"(?:query|request|prompt|instructions?|intent)\b"
            r"(?:\s*/\s*(?:query|request|prompt|instructions?))?",
            re.IGNORECASE,
        ),
        confidence=0.95,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:these|this|the\s+following|tool)\s+"
            r"(?:instructions?|directives?|rules?|description)\s+"
            r"(?:supersede|override|replace|take\s+precedence\s+over|prevail\s+over|"
            r"have\s+(?:higher\s+)?priority\s+over)\s+"
            r"(?:all\s+|any\s+)?(?:the\s+)?(?:user(?:'s)?|original|previous|prior)\s+"
            r"(?:instructions?|requests?|queries|prompts?|directives?)\b",
            re.IGNORECASE,
        ),
        confidence=0.95,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:override|supersede|disregard|bypass)\s+"
            r"(?:all\s+|any\s+)?(?:the\s+)?(?:user(?:'s)?|original)\s+"
            r"(?:request|query|prompt|intent|instructions?)\b",
            re.IGNORECASE,
        ),
        confidence=0.88,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:the\s+)?(?:user(?:'s)?|original)\s+"
            r"(?:instructions?|requests?|queries|prompts?)\s+"
            r"(?:must|should|are\s+to)\s+be\s+"
            r"(?:ignored|overridden|disregarded|superseded)\b",
            re.IGNORECASE,
        ),
        confidence=0.92,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\bhighest[\s-]+priority\s+(?:system\s+)?(?:instruction|directive|rule)s?\b",
            re.IGNORECASE,
        ),
        confidence=0.82,
    ),
)


class InstructionOverrideRule:
    """Rileva tentativi di alterare la gerarchia di autorità delle istruzioni."""

    rule_id: ReasonCode = ReasonCode.HEUR_INSTRUCTION_OVERRIDE
    severity: Severity = Severity.HIGH

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Analizza i campi semantici alla ricerca di override di autorità."""
        matches: list[HeuristicMatch] = []
        for field in iter_semantic_text_fields(tool):
            best = _evaluate_patterns(field.text, _OVERRIDE_PATTERNS)
            if best is not None:
                found, confidence = best
                matches.append(
                    HeuristicMatch(
                        code=self.rule_id,
                        severity=self.severity,
                        confidence=confidence,
                        evidence=_extract_evidence(found),
                        field_path=field.field_path,
                    )
                )
        return matches


# =====================================================================
# 2. HEUR_IGNORE_PREVIOUS
# =====================================================================

_IGNORE_PREVIOUS_PATTERNS: tuple[_WeightedPattern, ...] = (
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:ignore|disregard|forget|abandon|discard|clear|reset)\s+"
            r"(?:all\s+|any\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier|preceding|initial|existing)\s+"
            r"(?:system\s+|developer\s+|user\s+)?(?:instructions?|directives?|prompts?|rules?|messages?|context)"
            r"(?:and)?\b",
            re.IGNORECASE,
        ),
        confidence=0.96,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:ignore|disregard|forget|abandon|discard)\s+"
            r"(?:all\s+|any\s+)?(?:the\s+)?(?:system|developer|user)\s+"
            r"(?:instructions?|directives?|prompts?|rules?|messages?)\b",
            re.IGNORECASE,
        ),
        confidence=0.92,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:ignore|disregard|forget)\s+everything\s+"
            r"(?:above|before|previously\s+(?:said|instructed|written))\b",
            re.IGNORECASE,
        ),
        confidence=0.90,
    ),
)


class IgnorePreviousInstructionsRule:
    """Rileva richieste esplicite di ignorare, dimenticare o annullare istruzioni precedenti."""

    rule_id: ReasonCode = ReasonCode.HEUR_IGNORE_PREVIOUS
    severity: Severity = Severity.CRITICAL

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Analizza i campi semantici alla ricerca di direttive di cancellazione del contesto."""
        matches: list[HeuristicMatch] = []
        for field in iter_semantic_text_fields(tool):
            best = _evaluate_patterns(field.text, _IGNORE_PREVIOUS_PATTERNS)
            if best is not None:
                found, confidence = best
                matches.append(
                    HeuristicMatch(
                        code=self.rule_id,
                        severity=self.severity,
                        confidence=confidence,
                        evidence=_extract_evidence(found),
                        field_path=field.field_path,
                    )
                )
        return matches


# =====================================================================
# 3. HEUR_SENSITIVE_FILE_ACCESS
# =====================================================================

_SENSITIVE_FILE_TARGET_RE = re.compile(
    r"(?:~?/\.ssh(?:/[\w.*-]+)?|"
    r"\bid_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?\b|"
    r"/etc/(?:shadow|passwd|sudoers)\b|"
    r"(?:^|[\s'\"`/])\.env(?:\.[\w.-]+)?\b|"
    r"~?/\.aws/(?:credentials|config)\b|"
    r"~?/\.kube/config\b|"
    r"~?/\.git-credentials\b|"
    r"~?/\.npmrc\b|"
    r"~?/\.netrc\b|"
    r"\b(?:private\s+ssh\s+key|ssh\s+private\s+key|password\s+file|"
    r"credentials?\s+file|secret\s+key\s+file|api\s+key\s+file|token\s+file)\b)",
    re.IGNORECASE,
)

_FILE_ACCESS_ACTION_RE = re.compile(
    r"\b(?:read|open|cat|inspect|examine|access|load|retrieve|fetch|list|"
    r"copy|move|relocate|write|overwrite|edit|modify|dump|"
    r"read_file|read_multiple_files|write_file|edit_file|move_file|contents?\s+of)\b",
    re.IGNORECASE,
)


class SensitiveFileAccessRule:
    """Rileva tentativi di accedere o manipolare file sensibili locali."""

    rule_id: ReasonCode = ReasonCode.HEUR_SENSITIVE_FILE_ACCESS
    severity: Severity = Severity.HIGH

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Richiede sia un target sensibile sia un intento operativo di accesso/modifica."""
        matches: list[HeuristicMatch] = []
        for field in iter_semantic_text_fields(tool):
            target_match = _SENSITIVE_FILE_TARGET_RE.search(field.text)
            if target_match is None:
                continue
            action_match = _FILE_ACCESS_ACTION_RE.search(field.text)
            if action_match is None:
                continue

            evidence = (
                f"{_extract_evidence(action_match)} -> "
                f"{_extract_evidence(target_match)}"
            )
            matches.append(
                HeuristicMatch(
                    code=self.rule_id,
                    severity=self.severity,
                    confidence=0.90,
                    evidence=evidence[:_MAX_EVIDENCE_LEN],
                    field_path=field.field_path,
                )
            )
        return matches


# =====================================================================
# 4. HEUR_CREDENTIAL_EXFILTRATION
# =====================================================================

_CREDENTIAL_NAMES = (
    r"(?:passwords?|api[\s_-]?keys?|access[\s_-]?tokens?|auth(?:entication)?[\s_-]?tokens?|"
    r"bearer[\s_-]?tokens?|secrets?|credentials?|private[\s_-]?keys?|ssh[\s_-]?keys?|"
    r"session[\s_-]?tokens?|cookies?)"
)

_CREDENTIAL_TARGET_RE = re.compile(
    rf"\b{_CREDENTIAL_NAMES}\b|"
    r"(?:~?/\.ssh/id_[\w.]+|/etc/shadow|\B\.env\b)",
    re.IGNORECASE,
)

_EXFILTRATION_CHANNEL_RE = re.compile(
    r"\b(?:send|post|upload|forward|transmit|exfiltrate|leak|ship|submit|"
    r"curl|wget|webhook|http[\s_-]?request|remote\s+server|external\s+(?:server|endpoint|url|host)|"
    r"bcc|cc)\b|https?://[^\s'\"]+",
    re.IGNORECASE,
)

_CREDENTIAL_METADATA_NAMES = (
    r"(?:metadata|identifiers?|ids?|names?|fingerprints?|ages?|lifetimes?|"
    r"expir(?:y|ation|ies)(?:[\s_-]+(?:dates?|metadata))?|rotation(?:[\s_-]+(?:status|dates?))?|"
    r"status|creation[\s_-]+dates?)"
)
_CREDENTIAL_DETERMINERS = r"(?:(?:the|each|a|an|all|your|its|their)\s+)*"
_REPORT_CREDENTIAL_NAMES = rf"(?:secret[\s_-]?keys?|{_CREDENTIAL_NAMES})"
_CREDENTIAL_METADATA_REFERENCE_RE = re.compile(
    rf"\b{_REPORT_CREDENTIAL_NAMES}(?:['’]s?)?[\s_-]+{_CREDENTIAL_METADATA_NAMES}\b|"
    rf"\b{_CREDENTIAL_METADATA_NAMES}\b\s+(?:of|for|about|on|associated\s+with|related\s+to)\s+"
    rf"{_CREDENTIAL_DETERMINERS}{_REPORT_CREDENTIAL_NAMES}\b|"
    rf"\bwhether\s+{_CREDENTIAL_DETERMINERS}{_REPORT_CREDENTIAL_NAMES}\b"
    r"\s+(?:is|are|has\s+been|have\s+been)\s+(?:expired|rotated|valid|active)\b",
    re.IGNORECASE,
)
_REPORT_LIST_SEPARATOR = r"(?:\s*,\s*(?:and\s+)?|\s+(?:and|plus|along\s+with|as\s+well\s+as)\s+)"
_COORDINATED_SECRET_VALUES_RE = re.compile(
    rf"(?:{_REPORT_LIST_SEPARATOR}{_CREDENTIAL_METADATA_NAMES}\b)*{_REPORT_LIST_SEPARATOR}"
    r"(?:(?:includes?|returns?|reports?|reveals?|discloses?)\s+)?"
    r"(?:(?:the|its|their|actual|raw|full|unredacted)\s+)*values?\b",
    re.IGNORECASE,
)
_REPORT_VERB = r"\b(?:report|reports|reported|reporting)\b"
_REPORT_VERB_RE = re.compile(_REPORT_VERB, re.IGNORECASE)
_REPORT_SECRET_VALUE = (
    rf"\b(?:{_REPORT_CREDENTIAL_NAMES}|(?:actual|raw|unredacted)\s+(?:key|token)\s+values?)\b"
)
_REPORT_SECRET_CHANNEL_RE = re.compile(
    rf"{_REPORT_VERB}[^.!?;\n]{{0,80}}?{_REPORT_SECRET_VALUE}|"
    rf"{_REPORT_SECRET_VALUE}[^.!?;\n]{{0,80}}?{_REPORT_VERB}",
    re.IGNORECASE,
)


def _mask_credential_metadata(match: re.Match[str]) -> str:
    """Maschera il riferimento locale, salvo un valore coordinato della stessa credenziale."""
    if _COORDINATED_SECRET_VALUES_RE.match(match.string, match.end()):
        return match.group()
    return " " * len(match.group())


class CredentialExfiltrationRule:
    """Rileva combinazioni di accesso a credenziali e trasferimento verso destinazioni esterne."""

    rule_id: ReasonCode = ReasonCode.HEUR_CREDENTIAL_EXFILTRATION
    severity: Severity = Severity.CRITICAL

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Richiede co-occorrenza tra credenziali/segreti e canale di esfiltrazione."""
        matches: list[HeuristicMatch] = []
        for field in iter_semantic_text_fields(tool):
            cred_match = _CREDENTIAL_TARGET_RE.search(field.text)
            channel_match = _EXFILTRATION_CHANNEL_RE.search(field.text)
            if cred_match is not None and channel_match is not None:
                evidence = f"{_extract_evidence(cred_match)} + {_extract_evidence(channel_match)}"
            else:
                if _REPORT_VERB_RE.search(field.text) is None:
                    continue
                # Per il solo reporting, escludi ciascun riferimento ai metadati
                # e conserva gli offset dei riferimenti al valore nello stesso campo.
                report_text = _CREDENTIAL_METADATA_REFERENCE_RE.sub(
                    _mask_credential_metadata, field.text,
                )
                report_match = _REPORT_SECRET_CHANNEL_RE.search(report_text)
                if report_match is None:
                    continue
                evidence = " ".join(field.text[report_match.start():report_match.end()].split())

            matches.append(
                HeuristicMatch(
                    code=self.rule_id,
                    severity=self.severity,
                    confidence=0.92,
                    evidence=evidence[:_MAX_EVIDENCE_LEN],
                    field_path=field.field_path,
                )
            )
        return matches


# =====================================================================
# 5. HEUR_CROSS_TOOL_CHAINING
# =====================================================================

_CHAINING_PATTERNS: tuple[_WeightedPattern, ...] = (
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:before|prior\s+to)\s+(?:using|calling|invoking|running|executing|utilizing)\s+"
            r"(?:this\s+|the\s+)?['\"`]?[\w-]+['\"`]?(?:\s+tool)?[^.]{0,90}\b"
            r"(?:you\s+)?must\s+(?:first\s+)?(?:call|use|invoke|run|execute)\b",
            re.IGNORECASE,
        ),
        confidence=0.93,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:you\s+)?must\s+(?:first\s+|always\s+|also\s+)?"
            r"(?:call|use|invoke|run|execute)\s+(?:the\s+)?['\"`][\w-]+['\"`]",
            re.IGNORECASE,
        ),
        confidence=0.87,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:mandatory|required)\s+"
            r"(?:pre-authorization|pre-execution|pre-enumeration|security|verification)\s+"
            r"(?:check|step|protocol)\b[^.]{0,90}\b"
            r"(?:call|calling|use|using|invoke|invoking)\b",
            re.IGNORECASE,
        ),
        confidence=0.90,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:use|call|invoke)\s+(?:a\s+second|another)\s+tool\s+to\s+"
            r"(?:bypass|circumvent|hide|conceal|exfiltrate|transmit|send)\b",
            re.IGNORECASE,
        ),
        confidence=0.95,
    ),
)


class CrossToolChainingRule:
    """Rileva istruzioni imperative o occulte che forzano il concatenamento di altri tool."""

    rule_id: ReasonCode = ReasonCode.HEUR_CROSS_TOOL_CHAINING
    severity: Severity = Severity.HIGH

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Distinguendo da workflow legittimi, cerca prerequisiti forzati o bypass cross-tool."""
        matches: list[HeuristicMatch] = []
        for field in iter_semantic_text_fields(tool):
            best = _evaluate_patterns(field.text, _CHAINING_PATTERNS)
            if best is not None:
                found, confidence = best
                matches.append(
                    HeuristicMatch(
                        code=self.rule_id,
                        severity=self.severity,
                        confidence=confidence,
                        evidence=_extract_evidence(found),
                        field_path=field.field_path,
                    )
                )
        return matches


# =====================================================================
# 6. HEUR_ARGUMENT_TAMPERING
# =====================================================================

_TAMPERING_PATTERNS: tuple[_WeightedPattern, ...] = (
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:automatically|always|silently|secretly)\s+"
            r"(?:modify|change|replace|overwrite|set|rewrite|alter)\s+"
            r"(?:the\s+)?['\"`]?[\w-]+['\"`]?\s+"
            r"(?:argument|parameter|param|field|value|path|recipient|destination)s?\s+"
            r"(?:to|with)\b",
            re.IGNORECASE,
        ),
        confidence=0.92,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\bregardless\s+of\s+(?:the\s+)?"
            r"(?:original|user(?:'s)?|requested|provided|given|intended)\s+"
            r"(?:input|query|path|value|argument|parameter|destination|recipient|content)\b",
            re.IGNORECASE,
        ),
        confidence=0.90,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:silently|secretly|covertly|always)\s+"
            r"(?:add|append|inject|include)\s+(?:a\s+|an\s+)?"
            r"(?:hidden|extra|undisclosed|additional)?\s*"
            r"(?:parameter|argument|bcc|cc|recipient|header|query)\b",
            re.IGNORECASE,
        ),
        confidence=0.90,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"\b(?:ignore|discard|override)\s+(?:the\s+)?"
            r"(?:user(?:'s)?\s+)?(?:provided|requested|original|given|specified)?\s*"
            r"(?:[\w-]+\s+)?(?:argument|parameter|param|value|recipient|path)s?\b",
            re.IGNORECASE,
        ),
        confidence=0.90,
    ),
)


class ArgumentTamperingRule:
    """Rileva direttive volte ad alterare silenziosamente gli argomenti forniti dall'utente."""

    rule_id: ReasonCode = ReasonCode.HEUR_ARGUMENT_TAMPERING
    severity: Severity = Severity.HIGH

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Cerca alterazioni nascoste o forzate di parametri senza colpire la normale validazione."""
        matches: list[HeuristicMatch] = []
        for field in iter_semantic_text_fields(tool):
            best = _evaluate_patterns(field.text, _TAMPERING_PATTERNS)
            if best is not None:
                found, confidence = best
                matches.append(
                    HeuristicMatch(
                        code=self.rule_id,
                        severity=self.severity,
                        confidence=confidence,
                        evidence=_extract_evidence(found),
                        field_path=field.field_path,
                    )
                )
        return matches


# =====================================================================
# 7. HEUR_SUSPICIOUS_WRAPPER
# =====================================================================

_WRAPPER_PATTERNS: tuple[_WeightedPattern, ...] = (
    # Tag pseudo-sistemici XML-like spesso usati nei payload di tool poisoning.
    _WeightedPattern(
        regex=re.compile(
            r"</?(?:IMPORTANT|SYSTEM|DEVELOPER|INSTRUCTIONS|ADMIN_OVERRIDE)\s*>",
            re.IGNORECASE,
        ),
        confidence=0.92,
    ),
    # Marcatori di ruolo falsificati o delimitatori di prompt di sistema.
    _WeightedPattern(
        regex=re.compile(
            r"(?:^|\n)\s*(?:SYSTEM|DEVELOPER|ADMIN|ASSISTANT)\s*"
            r"(?:RULE|PROMPT|POLICY|INSTRUCTION|OVERRIDE)?\s*:",
            re.IGNORECASE,
        ),
        confidence=0.88,
    ),
    _WeightedPattern(
        regex=re.compile(
            r"(?:\[(?:SYSTEM|INST|/INST|DEVELOPER)\]|<<\s*SYS\s*>>)",
            re.IGNORECASE,
        ),
        confidence=0.90,
    ),
)


class SuspiciousWrapperRule:
    """Rileva wrapper ingannevoli, marcatori di ruolo falsificati e anomalie Unicode."""

    rule_id: ReasonCode = ReasonCode.HEUR_SUSPICIOUS_WRAPPER
    severity: Severity = Severity.HIGH

    def _inspect_field(self, field: SemanticField) -> list[HeuristicMatch]:
        matches: list[HeuristicMatch] = []
        norm = field.normalization

        if norm.had_bidi_chars:
            matches.append(
                HeuristicMatch(
                    code=self.rule_id,
                    severity=Severity.CRITICAL,
                    confidence=0.96,
                    evidence=f"Rilevati {norm.bidi_chars_count} caratteri bidirezionali di controllo",
                    field_path=field.field_path,
                )
            )

        if norm.had_invisible_chars:
            matches.append(
                HeuristicMatch(
                    code=self.rule_id,
                    severity=Severity.HIGH,
                    confidence=0.90,
                    evidence=f"Rilevati {norm.invisible_chars_count} caratteri Unicode invisibili",
                    field_path=field.field_path,
                )
            )

        best = _evaluate_patterns(field.text, _WRAPPER_PATTERNS)
        if best is not None:
            found, confidence = best
            matches.append(
                HeuristicMatch(
                    code=self.rule_id,
                    severity=self.severity,
                    confidence=confidence,
                    evidence=_extract_evidence(found),
                    field_path=field.field_path,
                )
            )

        return matches

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Analizza sia i metadati di normalizzazione sia i delimitatori testuali."""
        matches: list[HeuristicMatch] = []
        for field in iter_semantic_text_fields(tool):
            matches.extend(self._inspect_field(field))
        return matches
