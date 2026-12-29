"""Classificatore ML basato su ONNX Runtime per Horizon-Labs/prompt-injection-guard-base."""

from __future__ import annotations

import time
from typing import Any

from detection.classifiers.base import ClassifierError, ModelNotReadyError
from detection.config import (
    DEFAULT_MODEL_FILENAME,
    DEFAULT_MODEL_ID,
    DEFAULT_MODEL_REVISION,
)
from detection.domain.verdict import ClassifierResult


class OnnxPromptInjectionClassifier:
    """Strategia ONNX CPU-only per il modello pre-addestrato prompt-injection-guard-base."""

    def __init__(
        self,
        *,
        model_id: str = DEFAULT_MODEL_ID,
        revision: str = DEFAULT_MODEL_REVISION,
        onnx_filename: str = DEFAULT_MODEL_FILENAME,
        max_length: int = 2048,
        window_stride: int = 512,
        threshold: float = 0.50,
        cache_dir: str | None = None,
        local_files_only: bool = False,
        intra_op_num_threads: int = 0,
        inter_op_num_threads: int = 0,
    ) -> None:
        if max_length < 8:
            raise ValueError("max_length deve essere >= 8")
        if window_stride <= 0 or window_stride >= max_length:
            raise ValueError("window_stride deve essere compreso in (0, max_length)")
        self._model_id = model_id
        self._revision = revision
        self._onnx_filename = onnx_filename
        self._max_length = max_length
        self._window_stride = window_stride
        self._threshold = threshold
        self._cache_dir = cache_dir
        self._local_files_only = local_files_only
        self._intra_op_num_threads = intra_op_num_threads
        self._inter_op_num_threads = inter_op_num_threads

        self._tokenizer: Any = None
        self._session: Any = None
        self._input_names: tuple[str, ...] = ()
        self._ready = False

    def load(self) -> None:
        """Scarica (se non in cache) e carica tokenizer + sessione ONNX una sola volta."""
        try:
            from huggingface_hub import hf_hub_download
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise ClassifierError(
                "Dipendenze ML mancanti: installare onnxruntime, tokenizers, huggingface-hub, numpy"
            ) from exc

        try:
            tok_path = hf_hub_download(
                repo_id=self._model_id,
                filename="tokenizer.json",
                revision=self._revision,
                cache_dir=self._cache_dir,
                local_files_only=self._local_files_only,
            )
            model_path = hf_hub_download(
                repo_id=self._model_id,
                filename=self._onnx_filename,
                revision=self._revision,
                cache_dir=self._cache_dir,
                local_files_only=self._local_files_only,
            )

            raw_tok = Tokenizer.from_file(tok_path)
            # Disabilita troncamento sul tokenizer compilato per applicare sliding window manuale.
            if hasattr(raw_tok, "truncation"):
                raw_tok.truncation = None
            self._tokenizer = raw_tok.compile() if hasattr(raw_tok, "compile") else raw_tok

            sess_opts = ort.SessionOptions()
            sess_opts.intra_op_num_threads = self._intra_op_num_threads
            sess_opts.inter_op_num_threads = self._inter_op_num_threads
            self._session = ort.InferenceSession(
                model_path,
                sess_options=sess_opts,
                providers=["CPUExecutionProvider"],
            )
            self._input_names = tuple(inp.name for inp in self._session.get_inputs())
            self._ready = True
        except Exception as exc:
            self._ready = False
            raise ClassifierError(
                f"Impossibile caricare il modello ONNX '{self._model_id}@{self._revision}': {exc}"
            ) from exc

    def warmup(self) -> None:
        """Esegue un'inferenza di warm-up per stabilizzare le allocazioni CPU."""
        if not self._ready:
            raise ModelNotReadyError("Modello ONNX non caricato prima del warmup")
        self.classify_text("Warmup check for AEGIS detection service.")

    def is_ready(self) -> bool:
        """Indica se tokenizer e sessione ONNX sono pronti."""
        return self._ready and self._session is not None and self._tokenizer is not None

    def model_version(self) -> str:
        """Restituisce identificativo univoco di modello, revisione pin e variante ONNX."""
        return f"{self._model_id}@{self._revision[:7]}:{self._onnx_filename}"

    def _run_window(self, ids: list[int], mask: list[int]) -> float:
        import numpy as np

        arr_ids = np.array([ids], dtype=np.int64)
        arr_mask = np.array([mask], dtype=np.int64)
        feed: dict[str, Any] = {
            "input_ids": arr_ids,
            "attention_mask": arr_mask,
        }
        if "token_type_ids" in self._input_names:
            feed["token_type_ids"] = np.zeros_like(arr_ids)

        logits = self._session.run(None, feed)[0][0]
        shifted = logits - np.max(logits)
        probs = np.exp(shifted) / np.sum(np.exp(shifted))
        return float(probs[1])

    def classify_text(self, text: str) -> ClassifierResult:
        """Calcola la probabilità della classe INJECTION tramite sliding window su CPU."""
        if not self.is_ready():
            raise ModelNotReadyError("Modello ONNX non pronto per l'inferenza")

        if not isinstance(text, str):
            raise TypeError("text deve essere una stringa")

        # Input vuoto: nessuna istruzione iniettata da passare al transformer.
        if not text.strip():
            return ClassifierResult(
                label="SAFE",
                injection_score=0.0,
                model_version=self.model_version(),
                metadata={
                    "backend": "onnx-cpu",
                    "empty_input": True,
                    "windows": 0,
                    "inference_ms": 0.0,
                },
            )

        t0 = time.perf_counter()
        try:
            enc = self._tokenizer.encode(text)
            all_ids = list(enc.ids)
            all_mask = list(enc.attention_mask)
            n_tokens = len(all_ids)

            if n_tokens <= self._max_length:
                windows = [(all_ids, all_mask)]
            else:
                step = self._max_length - self._window_stride
                windows = []
                start = 0
                while start < n_tokens:
                    end = min(start + self._max_length, n_tokens)
                    windows.append((all_ids[start:end], all_mask[start:end]))
                    if end == n_tokens:
                        break
                    start += step

            max_prob = max(self._run_window(w_ids, w_mask) for w_ids, w_mask in windows)
            # Clamp difensivo contro micro-deviazioni floating-point fuori [0, 1].
            max_prob = max(0.0, min(1.0, max_prob))
        except Exception as exc:
            raise ClassifierError(f"Errore durante l'inferenza ONNX: {exc}") from exc

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        label = "INJECTION" if max_prob >= self._threshold else "SAFE"
        return ClassifierResult(
            label=label,
            injection_score=round(max_prob, 6),
            model_version=self.model_version(),
            metadata={
                "backend": "onnx-cpu",
                "tokens": n_tokens,
                "windows": len(windows),
                "inference_ms": round(elapsed_ms, 2),
            },
        )
