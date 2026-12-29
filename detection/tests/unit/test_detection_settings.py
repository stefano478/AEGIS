"""Configurazione ONNX e manifesto delle versioni del Detector."""

from dataclasses import replace
import re
from types import SimpleNamespace
from unittest.mock import Mock

import huggingface_hub
import onnxruntime as ort
import pytest
import tokenizers

from detection.api.app import create_app
from detection.config import DetectionSettings


@pytest.mark.parametrize("field", ["intra_op_num_threads", "inter_op_num_threads"])
@pytest.mark.parametrize("bad_value", [-1, 1.5, True, 2**31])
def test_onnx_thread_counts_reject_invalid_settings(field, bad_value) -> None:
    with pytest.raises(ValueError, match=field):
        DetectionSettings(**{field: bad_value})


@pytest.mark.parametrize("env", ["AEGIS_ONNX_INTRA_OP_NUM_THREADS", "AEGIS_ONNX_INTER_OP_NUM_THREADS"])
@pytest.mark.parametrize("bad_value", ["garbage", "-1"])
def test_onnx_thread_counts_reject_invalid_env(monkeypatch, env, bad_value) -> None:
    monkeypatch.setenv(env, bad_value)
    with pytest.raises(ValueError):
        DetectionSettings.from_env()


@pytest.mark.parametrize("intra, inter", [(0, 0), (3, 2)])
def test_onnx_thread_counts_reach_the_shared_session(monkeypatch, intra, inter) -> None:
    monkeypatch.delenv("AEGIS_ONNX_INTRA_OP_NUM_THREADS", raising=False)
    monkeypatch.delenv("AEGIS_ONNX_INTER_OP_NUM_THREADS", raising=False)
    if intra:
        monkeypatch.setenv("AEGIS_ONNX_INTRA_OP_NUM_THREADS", str(intra))
        monkeypatch.setenv("AEGIS_ONNX_INTER_OP_NUM_THREADS", str(inter))
    monkeypatch.setattr(huggingface_hub, "hf_hub_download", Mock(side_effect=["tokenizer.json", "model.onnx"]))
    monkeypatch.setattr(tokenizers, "Tokenizer", SimpleNamespace(from_file=lambda _: object()))
    session = Mock()
    session.get_inputs.return_value = [SimpleNamespace(name="input_ids")]
    factory = Mock(return_value=session)
    monkeypatch.setattr(ort, "InferenceSession", factory)

    app = create_app(load_on_startup=False)
    clf = app.state.pipeline.classifier
    clf.load()

    factory.assert_called_once()
    options = factory.call_args.kwargs["sess_options"]
    assert options.intra_op_num_threads == intra
    assert options.inter_op_num_threads == inter
    assert options.execution_mode == ort.ExecutionMode.ORT_SEQUENTIAL
    assert factory.call_args.kwargs["providers"] == ["CPUExecutionProvider"]
    assert clf.is_ready()


def test_version_is_stable_across_operational_settings() -> None:
    settings = DetectionSettings()
    version = settings.compute_detector_version()
    assert re.fullmatch(r"det-0\.1\.0-[0-9a-f]{8}", version)
    assert version != "det-0.1.0-0aac3c40"
    assert version != "det-0.1.0-30d5bbd2"
    same_semantics = replace(
        settings, max_concurrent_classifications=1, intra_op_num_threads=2,
        inter_op_num_threads=1, hf_cache_dir="/other/cache", host="127.0.0.1",
        port=8001, local_files_only=True,
    )
    assert same_semantics.compute_detector_version() == version
    assert create_app(settings=settings).state.pipeline.detector_version() == version
    assert create_app(settings=same_semantics).state.pipeline.detector_version() == version


@pytest.mark.parametrize("component", [
    "normalization_version", "schema_extraction_version", "classifier_version",
    "aggregation_version", "rules_version",
])
def test_each_manifest_component_changes_the_version(component) -> None:
    settings = DetectionSettings()
    changed = replace(settings, **{component: "next"})
    assert settings.compute_detector_version() != changed.compute_detector_version()


def test_full_model_revision_and_window_settings_change_the_version() -> None:
    settings = DetectionSettings()
    different_revision = replace(settings, model_revision=settings.model_revision[:7] + "different")
    different_window = replace(settings, window_stride=settings.window_stride + 1)
    assert different_revision.compute_detector_version() != settings.compute_detector_version()
    assert different_window.compute_detector_version() != settings.compute_detector_version()
