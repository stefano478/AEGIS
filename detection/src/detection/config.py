"""Configurazione centralizzata e calcolo deterministico di detector_version."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os

from detection.domain.reasons import ReasonCode, Severity

SERVICE_VERSION = "0.1.0"
RULES_VERSION = "heur-1.2.0"
NORMALIZATION_VERSION = "1"
SCHEMA_EXTRACTION_VERSION = "2"
CLASSIFIER_VERSION = "1"
AGGREGATION_VERSION = "1"

DEFAULT_MODEL_ID = "Horizon-Labs/prompt-injection-guard-base"
DEFAULT_MODEL_REVISION = "ada120c45cc8b32ef3e692b84f9cb3810bb3ed89"
DEFAULT_MODEL_FILENAME = "onnx/model_quantized.onnx"


@dataclass(frozen=True, slots=True)
class ThresholdSettings:
    """Soglie configurabili per l'aggregazione tra ML ed euristiche."""

    ml_suspicious_threshold: float = 0.50
    ml_malicious_threshold: float = 0.70
    high_count_for_malicious: int = 2
    critical_floor_score: float = 0.90
    multi_high_floor_score: float = 0.80
    high_floor_score: float = 0.65
    medium_floor_score: float = 0.45
    low_floor_score: float = 0.25

    def __post_init__(self) -> None:
        if not (0.0 <= self.ml_suspicious_threshold <= self.ml_malicious_threshold <= 1.0):
            raise ValueError(
                "Soglie ML non valide: atteso 0.0 <= ml_suspicious <= ml_malicious <= 1.0"
            )
        if self.high_count_for_malicious < 1:
            raise ValueError("high_count_for_malicious deve essere >= 1")

    def floor_for_severity(self, severity: Severity, high_count: int = 1) -> float:
        """Restituisce il pavimento di rischio associato alla severità euristica."""
        if severity == Severity.CRITICAL:
            return self.critical_floor_score
        if severity == Severity.HIGH:
            if high_count >= self.high_count_for_malicious:
                return self.multi_high_floor_score
            return self.high_floor_score
        if severity == Severity.MEDIUM:
            return self.medium_floor_score
        return self.low_floor_score


@dataclass(frozen=True, slots=True)
class DetectionSettings:
    """Configurazione complessiva del Detection Service."""

    service_version: str = SERVICE_VERSION
    rules_version: str = RULES_VERSION
    model_id: str = DEFAULT_MODEL_ID
    model_revision: str = DEFAULT_MODEL_REVISION
    model_filename: str = DEFAULT_MODEL_FILENAME
    max_sequence_length: int = 2048
    window_stride: int = 512
    max_concurrent_classifications: int = 4
    hf_cache_dir: str | None = None
    local_files_only: bool = False
    host: str = "0.0.0.0"
    port: int = 8000
    thresholds: ThresholdSettings = ThresholdSettings()
    intra_op_num_threads: int = 0
    inter_op_num_threads: int = 0
    normalization_version: str = NORMALIZATION_VERSION
    schema_extraction_version: str = SCHEMA_EXTRACTION_VERSION
    classifier_version: str = CLASSIFIER_VERSION
    aggregation_version: str = AGGREGATION_VERSION

    def __post_init__(self) -> None:
        if self.max_concurrent_classifications < 1:
            raise ValueError("max_concurrent_classifications deve essere >= 1")
        for field in ("intra_op_num_threads", "inter_op_num_threads"):
            value = getattr(self, field)
            if type(value) is not int or not 0 <= value <= 2**31 - 1:
                raise ValueError(f"{field} deve essere un intero non negativo a 32 bit")

    @classmethod
    def from_env(cls) -> DetectionSettings:
        """Costruisce la configurazione leggendo le variabili d'ambiente opzionali."""
        susp_thr = float(os.getenv("AEGIS_ML_SUSPICIOUS_THRESHOLD", "0.50"))
        mal_thr = float(os.getenv("AEGIS_ML_MALICIOUS_THRESHOLD", "0.70"))
        cache_dir = os.getenv("AEGIS_HF_CACHE_DIR") or os.getenv("HF_HOME") or None
        local_only = os.getenv("AEGIS_HF_LOCAL_ONLY", "false").lower() in {
            "1",
            "true",
            "yes",
        }
        return cls(
            model_id=os.getenv("AEGIS_MODEL_ID", DEFAULT_MODEL_ID),
            model_revision=os.getenv("AEGIS_MODEL_REVISION", DEFAULT_MODEL_REVISION),
            model_filename=os.getenv("AEGIS_MODEL_FILENAME", DEFAULT_MODEL_FILENAME),
            max_sequence_length=int(os.getenv("AEGIS_MAX_SEQ_LEN", "2048")),
            window_stride=int(os.getenv("AEGIS_WINDOW_STRIDE", "512")),
            max_concurrent_classifications=int(
                os.getenv("AEGIS_MAX_CONCURRENT_CLASSIFICATIONS", "4")
            ),
            intra_op_num_threads=int(os.getenv("AEGIS_ONNX_INTRA_OP_NUM_THREADS", "0")),
            inter_op_num_threads=int(os.getenv("AEGIS_ONNX_INTER_OP_NUM_THREADS", "0")),
            hf_cache_dir=cache_dir,
            local_files_only=local_only,
            host=os.getenv("AEGIS_DETECTION_HOST", "0.0.0.0"),
            port=int(os.getenv("AEGIS_DETECTION_PORT", "8000")),
            thresholds=ThresholdSettings(
                ml_suspicious_threshold=susp_thr,
                ml_malicious_threshold=mal_thr,
            ),
        )

    def compute_detector_version(
        self,
        *,
        active_rule_codes: tuple[str, ...] | None = None,
        classifier_version: str | None = None,
    ) -> str:
        """Identifica il comportamento di classificazione, senza impostazioni operative."""
        rules_codes = (
            list(active_rule_codes)
            if active_rule_codes is not None
            else [code.value for code in ReasonCode]
        )
        payload = {
            "service_version": self.service_version,
            "components": {
                "normalization": self.normalization_version,
                "schema_extraction": self.schema_extraction_version,
                "classifier": self.classifier_version,
                "aggregation": self.aggregation_version,
                "rules": self.rules_version,
            },
            "active_rules": rules_codes,
            "classifier": {
                "implementation_model_version": classifier_version
                or f"{self.model_id}@{self.model_revision[:7]}:{self.model_filename}",
                "model_id": self.model_id,
                "model_revision": self.model_revision,
                "model_filename": self.model_filename,
                "max_sequence_length": self.max_sequence_length,
                "window_stride": self.window_stride,
            },
            "thresholds": {
                "ml_suspicious": self.thresholds.ml_suspicious_threshold,
                "ml_malicious": self.thresholds.ml_malicious_threshold,
                "high_count_for_malicious": self.thresholds.high_count_for_malicious,
                "critical_floor": self.thresholds.critical_floor_score,
                "multi_high_floor": self.thresholds.multi_high_floor_score,
                "high_floor": self.thresholds.high_floor_score,
                "medium_floor": self.thresholds.medium_floor_score,
                "low_floor": self.thresholds.low_floor_score,
            },
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        digest = hashlib.sha256(canonical).hexdigest()[:8]
        return f"det-{self.service_version}-{digest}"
