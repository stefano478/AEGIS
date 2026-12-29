"""Factory dell'applicazione FastAPI e gestione del ciclo di vita del modello ML."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import asyncio
import logging

import anyio
from fastapi import FastAPI

from detection.api.routes import ClassificationCounts, router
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
        intra_op_num_threads=cfg.intra_op_num_threads,
        inter_op_num_threads=cfg.inter_op_num_threads,
        cache_dir=cfg.hf_cache_dir,
        local_files_only=cfg.local_files_only,
    )
    pipeline = DetectionPipeline(settings=cfg, classifier=clf)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        app_instance.state.inference_limiter = anyio.CapacityLimiter(
            cfg.max_concurrent_classifications
        )
        app_instance.state.classification_tasks = set()
        app_instance.state.classification_counts = ClassificationCounts()
        logger.info(
            "Inference concurrency limit configured: %d",
            cfg.max_concurrent_classifications,
        )
        if load_on_startup and not clf.is_ready():
            try:
                clf.load()
                clf.warmup()
            except Exception as exc:
                # Non maschera il guasto: lascia il servizio non-ready (503 su /ready e /v1/classify).
                logger.error("Caricamento modello ML fallito all'avvio (%s)", type(exc).__name__)
        try:
            yield
        finally:
            await asyncio.gather(*app_instance.state.classification_tasks, return_exceptions=True)
            del app_instance.state.classification_counts
            del app_instance.state.classification_tasks
            del app_instance.state.inference_limiter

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
    detection_logger = logging.getLogger("detection")
    detection_logger.setLevel(logging.INFO)
    if not detection_logger.handlers:
        detection_logger.addHandler(logging.StreamHandler())
    detection_logger.propagate = False
    return create_app()
