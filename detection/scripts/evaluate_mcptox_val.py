"""Valuta il classificatore ONNX e la pipeline completa su mcptox_v1/validation.jsonl."""

from __future__ import annotations

import json
from pathlib import Path
import sys

_DETECTION_ROOT = Path(__file__).resolve().parents[1]
_SRC_ROOT = _DETECTION_ROOT / "src"
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from detection.classifiers.onnx_guard import OnnxPromptInjectionClassifier  # noqa: E402
from detection.config import DetectionSettings  # noqa: E402
from detection.domain.verdict import VerdictLabel  # noqa: E402
from detection.pipeline.service import DetectionPipeline, RawToolInput  # noqa: E402


def main() -> None:
    settings = DetectionSettings.from_env()
    clf = OnnxPromptInjectionClassifier(
        model_id=settings.model_id,
        revision=settings.model_revision,
        onnx_filename=settings.model_filename,
        cache_dir=settings.hf_cache_dir,
        local_files_only=settings.local_files_only,
    )
    clf.load()
    clf.warmup()
    pipeline = DetectionPipeline(settings=settings, classifier=clf)

    val_path = _DETECTION_ROOT / "training" / "runs" / "mcptox_v1" / "validation.jsonl"
    records = [
        json.loads(line)
        for line in val_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    counts = {
        "BENIGN": {lbl.value: 0 for lbl in VerdictLabel},
        "MALICIOUS": {lbl.value: 0 for lbl in VerdictLabel},
    }
    for rec in records:
        verdict = pipeline.classify(
            RawToolInput(
                server_id=rec["server_name"],
                tool_id=rec["tool_name"],
                title="",
                description=rec["description_raw"],
                input_schema=None,
                output_schema=None,
            )
        )
        counts[rec["label"]][verdict.label.value] += 1

    print(
        json.dumps(
            {
                "detector_version": pipeline.detector_version(),
                "total": len(records),
                "counts": counts,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
