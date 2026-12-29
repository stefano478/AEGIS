"""Route HTTP FastAPI per il Detection Service."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
import logging
import time

import anyio
from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from starlette.requests import ClientDisconnect

from detection.api.schemas import (
    ClassifyRequestDTO,
    ClassifyResponseDTO,
    ErrorResponseDTO,
    StrictJsonError,
    VerdictDTO,
    VersionResponseDTO,
    parse_strict_json,
)
from detection.classifiers.base import ClassifierError, ModelNotReadyError
from detection.domain.verdict import Verdict
from detection.pipeline.service import DetectionPipeline, RawToolInput

router = APIRouter()
logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ClassificationCounts:
    # Letti e aggiornati solo sull'event loop.
    active: int = 0
    cancelled: int = 0


@dataclass(slots=True)
class _Classification:
    counts: ClassificationCounts
    request_started: float
    queued_at: float | None = None
    started_at: float | None = None
    pipeline_ms: float | None = None
    concurrent_at_start: int | None = None
    cancelled: bool = False

    def start(self) -> bool:
        # Chiamato dal thread su event loop. Una disconnessione può vincere
        # anche dopo l'assegnazione dello slot, prima di entrare nella pipeline.
        if self.cancelled:
            return False
        self.started_at = time.perf_counter()
        self.counts.active += 1
        self.concurrent_at_start = self.counts.active
        return True

    def cancel(self) -> None:
        if self.cancelled:
            return
        self.cancelled = True
        self.counts.cancelled += 1
        if self.started_at is None:
            event = (
                "classification_cancelled_queued"
                if self.queued_at is not None
                else "classification_cancelled_receiving_body"
            )
            self.log(event)

    def log(self, event: str, metrics: dict[str, int | float] | None = None) -> None:
        now = time.perf_counter()
        slot_wait_ms = None
        if self.queued_at is not None:
            slot_wait_ms = round(((self.started_at or now) - self.queued_at) * 1000, 2)
        logger.info(json.dumps({
            "event": event,
            "slot_wait_ms": slot_wait_ms,
            "pipeline_ms": self.pipeline_ms,
            "total_ms": round((now - self.request_started) * 1000, 2),
            "concurrent_classifications": self.concurrent_at_start or self.counts.active,
            "cancelled": self.cancelled,
            "cancelled_requests_total": self.counts.cancelled,
            **(metrics or {}),
        }, separators=(",", ":")))


async def _classify_in_worker(
    pipeline: DetectionPipeline,
    raw: RawToolInput,
    limiter: anyio.CapacityLimiter,
    job: _Classification,
) -> Verdict | None:
    def run_pipeline() -> tuple[Verdict, dict[str, int | float]] | None:
        if not anyio.from_thread.run_sync(job.start):
            return None
        started = time.perf_counter()
        try:
            return pipeline.classify_with_metadata(raw)
        finally:
            job.pipeline_ms = round((time.perf_counter() - started) * 1000, 2)

    event = "classification_failed"
    metrics = None
    try:
        # Lo stesso limiter governa l'ingresso nel pool e la durata del worker.
        result = await anyio.to_thread.run_sync(run_pipeline, limiter=limiter)
        if result is None:
            return None
        verdict, metrics = result
        event = "classification_completed"
        return verdict
    finally:
        if job.started_at is not None:
            if job.cancelled:
                event += "_after_disconnect"
            job.counts.active -= 1
            job.log(event, metrics)


async def _watch_disconnect(
    request: Request,
    job: _Classification,
    worker: asyncio.Task[Verdict | None],
) -> None:
    # Il body è già stato letto. Sotto ASGI la chiusura del socket arriva
    # tramite receive(); la route non viene necessariamente annullata.
    while (await request.receive())["type"] != "http.disconnect":
        pass
    job.cancel()
    if job.started_at is None:
        worker.cancel()


def _error_response(status_code: int, error_code: str, message: str) -> JSONResponse:
    body = ErrorResponseDTO(error_code=error_code, message=message).model_dump()
    return JSONResponse(status_code=status_code, content=body)


def _get_pipeline(request: Request) -> DetectionPipeline:
    return request.app.state.pipeline


@router.get("/health", status_code=status.HTTP_200_OK)
async def health() -> dict[str, str]:
    """Liveness probe del servizio HTTP."""
    return {"status": "ok"}


@router.get("/ready")
async def readiness(request: Request) -> JSONResponse:
    """Readiness probe: restituisce 200 solo se il modello ML è carico e pronto."""
    pipeline = _get_pipeline(request)
    if not pipeline.is_ready():
        return _error_response(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "detector_unavailable",
            "Modello ML non ancora caricato o non disponibile",
        )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "status": "ready",
            "ready": True,
            "detector_version": pipeline.detector_version(),
        },
    )


@router.get("/v1/version", response_model=VersionResponseDTO)
async def version(request: Request) -> VersionResponseDTO:
    """Espone detector_version corrente (proposta §10.1 di CONTRACT-v1.md)."""
    pipeline = _get_pipeline(request)
    return VersionResponseDTO(detector_version=pipeline.detector_version())


@router.post("/v1/classify")
async def classify(request: Request) -> Response:
    """Classifica un descrittore MCP secondo CONTRACT-v1.md §3."""
    job = _Classification(request.app.state.classification_counts, time.perf_counter())
    try:
        raw_bytes = await request.body()
        payload = parse_strict_json(raw_bytes)
        req_dto = ClassifyRequestDTO.model_validate(payload)
    except ClientDisconnect:
        job.cancel()
        return Response(status_code=499)
    except asyncio.CancelledError:
        job.cancel()
        raise
    except (StrictJsonError, ValidationError, ValueError) as exc:
        return _error_response(status.HTTP_400_BAD_REQUEST, "bad_request", str(exc))

    job.queued_at = time.perf_counter()
    pending: set[asyncio.Task] = request.app.state.classification_tasks
    worker = asyncio.create_task(_classify_in_worker(
        _get_pipeline(request),
        req_dto.descriptor.to_raw_input(),
        request.app.state.inference_limiter,
        job,
    ))
    pending.add(worker)

    def consume_completed_task(task: asyncio.Task) -> None:
        pending.discard(task)
        if not task.cancelled():
            task.exception()

    worker.add_done_callback(consume_completed_task)
    disconnect = asyncio.create_task(_watch_disconnect(request, job, worker))
    try:
        await asyncio.wait((worker, disconnect), return_when=asyncio.FIRST_COMPLETED)
        if disconnect.done():
            disconnect.result()
            return Response(status_code=499)
        verdict = worker.result()
        assert verdict is not None
    except asyncio.CancelledError:
        job.cancel()
        if job.started_at is None:
            worker.cancel()
        raise
    except ModelNotReadyError as exc:
        return _error_response(status.HTTP_503_SERVICE_UNAVAILABLE, "detector_unavailable", str(exc))
    except ClassifierError as exc:
        return _error_response(status.HTTP_500_INTERNAL_SERVER_ERROR, "internal_error", str(exc))
    except Exception as exc:
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "internal_error",
            f"Errore interno imprevisto durante la classificazione: {exc}",
        )
    finally:
        disconnect.cancel()

    resp = ClassifyResponseDTO(
        schema_version=1,
        verdict=VerdictDTO.from_domain(verdict),
    )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=resp.model_dump(mode="json"),
        media_type="application/json; charset=utf-8",
    )
