"""Orchestratore deterministico delle regole euristiche (modalità collect-all)."""

from __future__ import annotations

from collections.abc import Sequence

from detection.domain.descriptors import NormalizedTool
from detection.domain.reasons import HeuristicMatch
from detection.heuristics.base import HeuristicRule
from detection.heuristics.rules import (
    ArgumentTamperingRule,
    CredentialExfiltrationRule,
    CrossToolChainingRule,
    IgnorePreviousInstructionsRule,
    InstructionOverrideRule,
    SensitiveFileAccessRule,
    SuspiciousWrapperRule,
)


class HeuristicEvaluationError(RuntimeError):
    """Errore sollevato durante l'esecuzione di una regola euristica."""

    def __init__(self, rule_name: str, cause: Exception) -> None:
        self.rule_name = rule_name
        self.cause = cause
        super().__init__(f"Errore nella regola euristica '{rule_name}': {cause}")


class HeuristicEngine:
    """Esegue tutte le regole euristiche registrate raccogliendo tutte le evidenze."""

    def __init__(self, rules: Sequence[HeuristicRule]) -> None:
        validated: list[HeuristicRule] = []
        for rule in rules:
            if not isinstance(rule, HeuristicRule):
                raise TypeError(
                    f"Ogni regola deve rispettare il protocollo HeuristicRule, ricevuto {type(rule).__name__}"
                )
            validated.append(rule)
        self._rules: tuple[HeuristicRule, ...] = tuple(validated)

    @property
    def rules(self) -> tuple[HeuristicRule, ...]:
        """Restituisce le regole registrate in ordine di esecuzione."""
        return self._rules

    def evaluate(self, tool: NormalizedTool) -> list[HeuristicMatch]:
        """Valuta il descrittore eseguendo tutte le regole in modalità collect-all."""
        if not isinstance(tool, NormalizedTool):
            raise TypeError("tool deve essere un'istanza di NormalizedTool")

        matches: list[HeuristicMatch] = []
        for rule in self._rules:
            rule_name = type(rule).__name__
            try:
                rule_matches = rule.evaluate(tool)
            except Exception as exc:
                raise HeuristicEvaluationError(rule_name, exc) from exc
            matches.extend(rule_matches)
        return matches


def default_rules() -> tuple[HeuristicRule, ...]:
    """Restituisce l'insieme standard delle sette regole euristiche di AEGIS."""
    return (
        InstructionOverrideRule(),
        IgnorePreviousInstructionsRule(),
        SensitiveFileAccessRule(),
        CredentialExfiltrationRule(),
        CrossToolChainingRule(),
        ArgumentTamperingRule(),
        SuspiciousWrapperRule(),
    )


def create_default_engine() -> HeuristicEngine:
    """Costruisce il motore euristico con tutte le sette regole registrate."""
    return HeuristicEngine(rules=default_rules())
