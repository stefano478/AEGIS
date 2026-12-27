"""Client di decisione policy per i componenti autonomi di sicurezza AEGIS."""

from .opa import OPAClient, PolicyEvaluationError

__all__ = ["OPAClient", "PolicyEvaluationError"]
