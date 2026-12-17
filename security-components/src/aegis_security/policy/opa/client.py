"""Client Python fail-closed per la REST Data API di OPA."""

from __future__ import annotations

import json
import math
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from aegis_security.contracts import (
    Decision,
    PolicyInput,
    PolicyResult,
)
from aegis_security.contracts.protocols import PolicyClient


POLICY_ID = "aegis.tool_access"
POLICY_VERSION = "1"
DECISION_PATH = "/v1/data/aegis/policy/decision"


class PolicyEvaluationError(RuntimeError):
    """OPA non ha restituito una decisione valida; il chiamante deve chiudere in modo sicuro su DENY."""


class OPAClient(PolicyClient):
    """Invia la valutazione a un servizio OPA esterno tramite l'endpoint nominato."""

    def __init__(self, base_url: str = "http://127.0.0.1:8181", timeout: float = 1.0):
        """Valida URL e timeout e prepara l’endpoint nominato di OPA."""
        if not isinstance(base_url, str):
            raise TypeError("base_url must be a string")
        parsed = urlsplit(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("base_url must be an absolute http(s) URL")
        if parsed.query or parsed.fragment:
            raise ValueError("base_url must not contain a query or fragment")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive finite number")
        self._endpoint = base_url.rstrip("/") + DECISION_PATH
        self._timeout = float(timeout)

    @property
    def endpoint(self) -> str:
        """Restituisce l'endpoint nominato della decisione Rego."""
        return self._endpoint

    @property
    def timeout(self) -> float:
        """Restituisce il timeout configurato, espresso in secondi."""
        return self._timeout

    @staticmethod
    def _input_document(policy_input: PolicyInput) -> dict:
        """Converte i contratti Python nella struttura JSON attesa da Rego."""
        if not isinstance(policy_input, PolicyInput):
            raise TypeError("policy_input must be a contracts.PolicyInput")

        descriptor = policy_input.descriptor
        verdict = policy_input.verdict
        quarantine = policy_input.quarantine
        return {
            "schema_version": policy_input.schema_version,
            "descriptor": {
                "server_id": descriptor.server_id,
                "tool_id": descriptor.tool_id,
                "title": descriptor.title,
                "description": descriptor.description,
                "input_schema": descriptor.input_schema,
                "output_schema": descriptor.output_schema,
            },
            "fingerprint": str(policy_input.fingerprint),
            "verdict": {
                "label": verdict.label.value,
                "score": verdict.score,
                "reason_codes": list(verdict.reason_codes),
                "detector_version": verdict.detector_version,
            },
            "quarantine": {
                "approved": quarantine.approved,
                "status": quarantine.status.value,
                "approval_id": quarantine.approval_id,
            },
        }

    def decide(self, policy_input: PolicyInput) -> PolicyResult:
        """Richiede a OPA la decisione e valida rigorosamente la risposta.

        Args:
            policy_input: Input tipizzato da inviare alla policy.

        Returns:
            Decisione insieme all'identificativo e alla versione attesi.

        Raises:
            PolicyEvaluationError: Per errori di rete, timeout, risposta invalida
                o metadati della policy non corrispondenti.
            TypeError: Se l'input non è un ``PolicyInput``.
        """
        try:
            input_document = self._input_document(policy_input)
            request_body = json.dumps(
                {"input": input_document},
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise PolicyEvaluationError(f"policy input cannot be serialized: {exc}") from exc

        request = Request(
            self._endpoint,
            data=request_body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self._timeout) as response:
                status = response.getcode()
                response_body = response.read()
        except HTTPError as exc:
            exc.close()
            raise PolicyEvaluationError(f"OPA returned HTTP {exc.code}") from exc
        except (TimeoutError, URLError, OSError) as exc:
            raise PolicyEvaluationError(f"OPA request failed: {exc}") from exc

        if status is None or not 200 <= status < 300:
            raise PolicyEvaluationError(f"OPA returned HTTP {status}")
        try:
            decoded = json.loads(response_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PolicyEvaluationError("OPA returned malformed JSON") from exc
        if not isinstance(decoded, dict) or not isinstance(decoded.get("result"), dict):
            raise PolicyEvaluationError("OPA response is missing an object result")

        result = decoded["result"]
        decision_value = result.get("decision")
        policy_id = result.get("policy_id")
        policy_version = result.get("policy_version")
        if not isinstance(decision_value, str):
            raise PolicyEvaluationError("OPA result is missing a string decision")
        if not isinstance(policy_id, str) or not policy_id:
            raise PolicyEvaluationError("OPA result is missing a non-empty policy_id")
        if not isinstance(policy_version, str) or not policy_version:
            raise PolicyEvaluationError("OPA result is missing a non-empty policy_version")
        if policy_id != POLICY_ID:
            raise PolicyEvaluationError(
                f"OPA returned policy_id {policy_id!r}; expected {POLICY_ID!r}"
            )
        if policy_version != POLICY_VERSION:
            raise PolicyEvaluationError(
                f"OPA returned policy_version {policy_version!r}; expected {POLICY_VERSION!r}"
            )
        try:
            decision = Decision(decision_value)
        except ValueError as exc:
            raise PolicyEvaluationError(f"OPA returned unknown decision {decision_value!r}") from exc

        try:
            return PolicyResult(decision, policy_id, policy_version)
        except ValueError as exc:
            raise PolicyEvaluationError(f"OPA result violates PolicyResult contract: {exc}") from exc
