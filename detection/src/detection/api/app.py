"""Factory dell'applicazione FastAPI e gestione del ciclo di vita del modello ML."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI

from detection.api.routes import router
from detection.classifiers.base import ToolClassifier
from detection.classifiers.onnx_guard import OnnxPromptInjectionClassifier
from detection.config import DetectionSettings
from detection.pipeline.service import DetectionPipeline

logger = logging.getLogger(__name__)


def create_app(
    *,
    settings: DetectionSettings | None = None,
    classifier: ToolClassifier | None = None,
    load_on_startup: bool = True,
) -> FastAPI:
    """Crea l'istanza FastAPI caricando e riscaldando il classificatore all'avvio."""
    cfg = settings or DetectionSettings.from_env()
    clf: ToolClassifier = classifier or OnnxPromptInjectionClassifier(
        model_id=cfg.model_id,
        revision=cfg.model_revision,
        onnx_filename=cfg.model_filename,
        max_length=cfg.max_sequence_length,
        window_stride=cfg.window_stride,
        threshold=cfg.thresholds.ml_suspicious_threshold,
        cache_dir=cfg.hf_cache_dir,
        local_files_only=cfg.local_files_only,
    )
    pipeline = DetectionPipeline(settings=cfg, classifier=clf)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        if load_on_startup and not clf.is_ready():
            try:
                clf.load()
                clf.warmup()
            except Exception as exc:
                # Non maschera il guasto: lascia il servizio non-ready (503 su /ready e /v1/classify).
                logger.exception("Caricamento modello ML fallito all'avvio: %s", exc)
        yield

    app = FastAPI(
        title="AEGIS Detection Service",
        version=cfg.service_version,
        lifespan=lifespan,
    )
    app.state.pipeline = pipeline
    app.include_router(router)
    return app


def get_default_app() -> FastAPI:
    """Entrypoint ASGI per Uvicorn."""
    return create_app()
