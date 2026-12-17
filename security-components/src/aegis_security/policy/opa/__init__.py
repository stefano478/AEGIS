"""Client REST e policy Rego destinati a un processo OPA esterno."""

from .client import OPAClient, PolicyEvaluationError

__all__ = ["OPAClient", "PolicyEvaluationError"]
