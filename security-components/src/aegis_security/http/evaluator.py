"""Adapter HTTP stretto per il contratto AEGIS Evaluator v1."""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from aegis_security.application.errors import AuditPersistenceError, EvaluationError
from aegis_security.contracts import Descriptor, Verdict, VerdictLabel


class BadRequest(ValueError):
    """Corpo HTTP non valido o non conforme al contratto."""


_LOGGER = logging.getLogger(__name__)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BadRequest(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise BadRequest(f"non-JSON numeric constant: {value}")


def _object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BadRequest(f"{name} must be an object")
    return value


def _exact_keys(value: dict[str, Any], expected: set[str], name: str) -> None:
    missing = expected - value.keys()
    extra = value.keys() - expected
    if missing:
        raise BadRequest(f"{name} is missing required fields: {', '.join(sorted(missing))}")
    if extra:
        raise BadRequest(f"{name} contains unsupported fields: {', '.join(sorted(extra))}")


def _parse_request(body: bytes) -> tuple[Descriptor, Verdict]:
    try:
        document = json.loads(
            body.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except BadRequest:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise BadRequest(f"malformed JSON request: {exc}") from exc

    root = _object(document, "request")
    _exact_keys(root, {"schema_version", "descriptor", "verdict"}, "request")
    version = root["schema_version"]
    if type(version) is not int or version != 1:
        raise BadRequest("schema_version must be integer 1")

    descriptor_data = _object(root["descriptor"], "descriptor")
    _exact_keys(
        descriptor_data,
        {"server_id", "tool_id", "title", "description", "input_schema", "output_schema"},
        "descriptor",
    )
    verdict_data = _object(root["verdict"], "verdict")
    _exact_keys(verdict_data, {"label", "score", "reason_codes", "detector_version"}, "verdict")

    try:
        label = VerdictLabel(verdict_data["label"])
    except (ValueError, TypeError) as exc:
        raise BadRequest("verdict.label is invalid") from exc
    score = verdict_data["score"]
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise BadRequest("verdict.score must be a number")
    codes = verdict_data["reason_codes"]
    if not isinstance(codes, list) or any(not isinstance(code, str) or not code for code in codes):
        raise BadRequest("verdict.reason_codes must be an array of non-empty strings")
    detector_version = verdict_data["detector_version"]
    if detector_version is not None and not isinstance(detector_version, str):
        raise BadRequest("verdict.detector_version must be a string or null")

    try:
        descriptor = Descriptor(**descriptor_data)
        verdict = Verdict(label, score, tuple(codes), detector_version)
    except (TypeError, ValueError, OverflowError) as exc:
        raise BadRequest(f"request violates the v1 contract: {exc}") from exc
    return descriptor, verdict


def _json_response(status_code: int, content: dict[str, Any]) -> Response:
    encoded = json.dumps(content, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    return Response(encoded, status_code=status_code, media_type="application/json; charset=utf-8")


def create_app(evaluator: Any) -> FastAPI:
    """Crea l'app HTTP intorno a un evaluator compatibile con la porta applicativa."""
    if not callable(getattr(evaluator, "evaluate", None)):
        raise TypeError("evaluator must provide a callable evaluate(descriptor, verdict)")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.evaluator = evaluator

    @app.get("/health")
    async def health() -> Response:
        return _json_response(200, {"status": "ok"})

    @app.post("/v1/evaluate")
    async def evaluate(request: Request) -> Response:
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            return _json_response(400, {"error_code": "bad_request", "message": "Content-Type must be application/json"})
        try:
            descriptor, verdict = _parse_request(await request.body())
        except BadRequest as exc:
            return _json_response(400, {"error_code": "bad_request", "message": str(exc)})

        try:
            result = await run_in_threadpool(evaluator.evaluate, descriptor, verdict)
            approval_id = result.approval.approval_id if result.approval is not None else None
            approval_status = result.approval.status.value if result.approval is not None else None
            if (approval_id is None) != (approval_status is None):
                raise RuntimeError("evaluation returned incomplete approval metadata")
            payload = {
                "schema_version": 1,
                "decision": result.policy_result.decision.value,
                "policy_id": result.policy_result.policy_id,
                "policy_version": result.policy_result.policy_version,
                "fingerprint": str(result.fingerprint),
                "approval_id": approval_id,
                "approval_status": approval_status,
                "audit_event_id": result.audit_event_id,
            }
            if not all(isinstance(payload[key], str) and payload[key] for key in ("policy_id", "policy_version", "fingerprint", "audit_event_id")):
                raise RuntimeError("evaluation returned incomplete response metadata")
            return _json_response(200, payload)
        except AuditPersistenceError as exc:
            _LOGGER.exception("audit persistence failed (event_id=%s)", exc.event_id)
            return _json_response(503, {"error_code": "audit_persistence_error", "message": "Audit persistence failed"})
        except EvaluationError as exc:
            if exc.error_code == "fingerprint_error":
                _LOGGER.exception("descriptor fingerprinting failed")
                return _json_response(422, {"error_code": "fingerprint_error", "message": "Descriptor cannot be fingerprinted"})
            _LOGGER.exception("Evaluator failed (error_code=%s)", exc.error_code)
            return _json_response(500, {"error_code": "internal_error", "message": "Internal evaluator error"})
        except Exception as exc:
            _LOGGER.exception("unexpected Evaluator HTTP failure")
            return _json_response(500, {"error_code": "internal_error", "message": "Internal evaluator error"})

    return app
