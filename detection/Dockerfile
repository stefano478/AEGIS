FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HOME=/cache/huggingface \
    AEGIS_HF_CACHE_DIR=/cache/huggingface \
    AEGIS_DETECTION_HOST=0.0.0.0 \
    AEGIS_DETECTION_PORT=8000

WORKDIR /app

# Copia metadati e codice sorgente del solo Detection Service (nessun peso incluso).
COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && mkdir -p /cache/huggingface

EXPOSE 8000

VOLUME ["/cache/huggingface"]

CMD ["uvicorn", "detection.api.app:get_default_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
