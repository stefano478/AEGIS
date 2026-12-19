"""Route HTTP FastAPI per il Detection Service."""

from __future__ import annotations

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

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
from detection.pipeline.service import DetectionPipeline

router = APIRouter()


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
async def classify(request: Request) -> JSONResponse:
    """Classifica un descrittore MCP secondo CONTRACT-v1.md §3."""
    raw_bytes = await request.body()
    try:
        payload = parse_strict_json(raw_bytes)
        req_dto = ClassifyRequestDTO.model_validate(payload)
    except (StrictJsonError, ValidationError, ValueError) as exc:
        return _error_response(
            status.HTTP_400_BAD_REQUEST,
            "bad_request",
            str(exc),
        )

    pipeline = _get_pipeline(request)
    try:
        verdict = pipeline.classify(req_dto.descriptor.to_raw_input())
    except ModelNotReadyError as exc:
        return _error_response(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "detector_unavailable",
            str(exc),
        )
    except ClassifierError as exc:
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "internal_error",
            str(exc),
        )
    except Exception as exc:
        return _error_response(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "internal_error",
            f"Errore interno imprevisto durante la classificazione: {exc}",
        )

    resp = ClassifyResponseDTO(
        schema_version=1,
        verdict=VerdictDTO.from_domain(verdict),
    )
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=resp.model_dump(mode="json"),
        media_type="application/json; charset=utf-8",
    )
