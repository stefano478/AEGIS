from __future__ import annotations

import asyncio
import json
import logging
from concurrent.futures import ThreadPoolExecutor
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from detection.api.app import create_app
from detection.classifiers.mock import MockToolClassifier
from detection.config import DetectionSettings
from detection.domain.verdict import ClassifierResult


def _payload(tool_id: str = "read_file") -> dict:
    return {
        "schema_version": 1,
        "descriptor": {
            "server_id": "filesystem",
            "tool_id": tool_id,
            "title": "Read file",
            "description": "Read a workspace file.",
            "input_schema": {"type": "object", "properties": {}},
            "output_schema": None,
        },
    }


class _BlockingClassifier(MockToolClassifier):
    def __init__(self) -> None:
        super().__init__(fixed_score=0.04)
        self.lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.calls = 0
        self.four_started = threading.Event()
        self.release = threading.Event()

    def wait_for_call(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                if self.calls:
                    return True
            time.sleep(0.005)
        return False

    def classify_text(self, text: str):
        with self.lock:
            self.calls += 1
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            if self.active == 4:
                self.four_started.set()
        try:
            if not self.release.wait(timeout=5):
                raise TimeoutError("test classifier release timed out")
            return super().classify_text(text)
        finally:
            with self.lock:
                self.active -= 1


def test_classification_does_not_block_health_and_caps_at_four_workers() -> None:
    classifier = _BlockingClassifier()
    app = create_app(
        settings=DetectionSettings(max_concurrent_classifications=4),
        classifier=classifier,
        load_on_startup=False,
    )

    with TestClient(app) as client, ThreadPoolExecutor(max_workers=6) as pool:
        pending = [pool.submit(client.post, "/v1/classify", json=_payload(f"tool_{i}")) for i in range(5)]
        assert classifier.four_started.wait(timeout=2)

        # A fifth request is waiting for a slot, while the event loop can still
        # serve lightweight endpoints.
        time.sleep(0.05)
        with classifier.lock:
            assert classifier.calls == 4
            assert classifier.max_active == 4
        assert pool.submit(client.get, "/health").result(timeout=0.5).status_code == 200
        assert pool.submit(client.get, "/ready").result(timeout=0.5).status_code == 200

        classifier.release.set()
        assert [future.result(timeout=3).status_code for future in pending] == [200] * 5
        assert classifier.calls == 5
        assert classifier.max_active == 4


@pytest.mark.anyio
async def test_cancelled_request_does_not_publish_late_result_or_release_slot_early() -> None:
    classifier = _BlockingClassifier()
    app = create_app(
        settings=DetectionSettings(max_concurrent_classifications=4),
        classifier=classifier,
        load_on_startup=False,
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            request = asyncio.create_task(client.post("/v1/classify", json=_payload("cancelled")))
            assert await asyncio.to_thread(classifier.wait_for_call, 2)
            request.cancel()
            await asyncio.sleep(0.05)
            assert request.cancelled()
            assert app.state.inference_limiter.borrowed_tokens == 1
            assert (await client.get("/health")).status_code == 200

            classifier.release.set()
            with pytest.raises(asyncio.CancelledError):
                await request

            deadline = time.monotonic() + 2
            while classifier.active and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            assert classifier.active == 0
            assert app.state.inference_limiter.borrowed_tokens == 0

            followup = await client.post("/v1/classify", json=_payload("after_cancel"))
            assert followup.status_code == 200
            assert followup.json()["verdict"]["label"] == "BENIGN"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


async def _wait_until(predicate) -> None:
    async with asyncio.timeout(2):
        while not predicate():
            await asyncio.sleep(0.005)


@pytest.mark.anyio
async def test_asgi_disconnect_cancels_queue_and_drains_running_worker(caplog) -> None:
    classifier = _BlockingClassifier()
    app = create_app(
        settings=DetectionSettings(max_concurrent_classifications=1),
        classifier=classifier,
        load_on_startup=False,
    )
    caplog.set_level(logging.INFO, logger="detection.api.routes")
    sentinel = "sensitive_descriptor_example"
    body = json.dumps(_payload(sentinel)).encode()

    def send_request():
        incoming: asyncio.Queue = asyncio.Queue()
        incoming.put_nowait({"type": "http.request", "body": body})
        sent = []

        async def send(message):
            sent.append(message)

        task = asyncio.create_task(app({
            "type": "http",
            "method": "POST",
            "path": "/v1/classify",
            "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
        }, incoming.get, send))
        return task, incoming, sent

    async def disconnect(task, incoming, sent):
        incoming.put_nowait({"type": "http.disconnect"})
        await asyncio.wait_for(task, timeout=1)
        assert [x["status"] for x in sent if x["type"] == "http.response.start"] == [499]
        assert all(not x.get("body") for x in sent)

    async with app.router.lifespan_context(app):
        limiter = app.state.inference_limiter
        try:
            running = send_request()
            assert await asyncio.to_thread(classifier.wait_for_call, 2)
            queued = send_request()
            await _wait_until(lambda: limiter.statistics().tasks_waiting == 1)

            await disconnect(*queued)
            await _wait_until(lambda: limiter.statistics().tasks_waiting == 0)
            await disconnect(*running)
            assert limiter.borrowed_tokens == 1
            assert classifier.calls == 1

            classifier.release.set()
            await _wait_until(lambda: not app.state.classification_tasks)
            assert limiter.borrowed_tokens == 0
            assert classifier.calls == 1
        finally:
            classifier.release.set()

    events = [json.loads(r.message) for r in caplog.records if r.name == "detection.api.routes"]
    assert [r["event"] for r in events] == [
        "classification_cancelled_queued",
        "classification_completed_after_disconnect",
    ]
    assert [r["cancelled_requests_total"] for r in events] == [1, 2]
    assert all(r["cancelled"] and r["concurrent_classifications"] == 1 for r in events)
    assert events[0]["pipeline_ms"] is None
    assert events[1]["pipeline_ms"] >= 0
    assert all(0 <= r["slot_wait_ms"] <= r["total_ms"] for r in events)
    assert sentinel not in caplog.text


def test_classification_logs_only_numeric_metrics(caplog) -> None:
    class ClassifierWithMetadata(MockToolClassifier):
        def classify_text(self, text: str) -> ClassifierResult:
            if "sensitive_error_example" in text:
                raise RuntimeError("sensitive_error_example")
            return ClassifierResult("SAFE", 0.04, "test-model", metadata={
                "tokens": 32,
                "windows": 1,
                "inference_ms": 1.25,
                "raw_text": text,
            })

    caplog.set_level(logging.INFO, logger="detection.api.routes")
    app = create_app(classifier=ClassifierWithMetadata(), load_on_startup=False)
    with TestClient(app) as client:
        successful = _payload()
        successful["descriptor"]["description"] = "sensitive_descriptor_example"
        response = client.post("/v1/classify", json=successful)
        assert response.status_code == 200
        assert response.json()["verdict"]["label"] == "BENIGN"
        assert response.json()["verdict"]["detector_version"] == client.get("/v1/version").json()["detector_version"]
        successful["descriptor"]["description"] = "sensitive_error_example"
        assert client.post("/v1/classify", json=successful).status_code == 500

    complete, failed = [
        json.loads(r.message) for r in caplog.records if r.name == "detection.api.routes"
    ]
    assert complete["event"] == "classification_completed"
    assert (complete["tokens"], complete["windows"], complete["inference_ms"]) == (32, 1, 1.25)
    assert complete["total_ms"] >= complete["pipeline_ms"]
    assert complete["cancelled_requests_total"] == 0
    assert failed["event"] == "classification_failed"
    assert "sensitive_" not in caplog.text


def test_uvicorn_entrypoint_emits_detection_info(monkeypatch, capsys) -> None:
    from detection.api.app import get_default_app

    logger = logging.getLogger("detection")
    monkeypatch.setattr(logger, "level", logging.NOTSET)
    monkeypatch.setattr(logger, "handlers", [])
    monkeypatch.setattr(logger, "propagate", True)
    try:
        get_default_app()
        logging.getLogger("detection.api.routes").info("test detection INFO")
        assert "test detection INFO" in capsys.readouterr().err
    finally:
        # setLevel invalida anche la cache dei livelli dei logger figli.
        logger.setLevel(logging.NOTSET)
