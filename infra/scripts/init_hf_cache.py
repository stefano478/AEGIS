"""Preload the exact ONNX model and tokenizer configured by Detection."""

from __future__ import annotations

import os

from detection.config import DetectionSettings
from huggingface_hub import hf_hub_download


def main() -> None:
    settings = DetectionSettings.from_env()
    cache_dir = settings.hf_cache_dir or os.environ.get("HF_HOME")
    if not cache_dir:
        raise RuntimeError("HF cache directory is not configured")

    # hf_hub_download reuses the revision-pinned cache entries and fetches only
    # missing files. A failed transfer raises and makes this one-shot service fail.
    for filename in ("tokenizer.json", settings.model_filename):
        path = hf_hub_download(
            repo_id=settings.model_id,
            revision=settings.model_revision,
            filename=filename,
            cache_dir=cache_dir,
        )
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            raise RuntimeError(f"Downloaded model artifact is missing or empty: {filename}")
        print(f"Model artifact ready: {filename}", flush=True)


if __name__ == "__main__":
    main()
