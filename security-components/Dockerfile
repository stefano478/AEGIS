FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && mkdir -p /data \
    && chown 10001:10001 /data \
    && chmod 0750 /data

USER 10001:10001

EXPOSE 8002

ENTRYPOINT ["evaluator-service"]
