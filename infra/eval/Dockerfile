# syntax=docker/dockerfile:1
# La direttiva sopra deve restare alla riga 1 per abilitare il parser BuildKit.

# =============================================================================
# Dockerfile per l'Evaluation Harness di AEGIS (`eval-harness` su rete `edge`)
#
# Contesto di build in `docker-compose.yml`: `./infra`
# Usare `./infra` come contesto consente di copiare sia lo script del benchmark
# (`eval/run_benchmark.py`) sia la ground truth (`benchmark/dataset.json`) da
# un'unica fonte di verità, senza duplicare il dataset nel repository.
#
# Il container si collega SOLO alla rete `edge` e parla esclusivamente con
# `http://gateway:8080/mcp`, simulando un host LLM esterno e rispettando il
# vincolo architetturale di non-bypassability.
# =============================================================================

# Immagine Python 3.12 ufficiale su Alpine Linux (`run_benchmark.py` usa solo stdlib).
FROM python:3.12-alpine

# Creiamo l'utente non-root `evaluser` (UID 10001) e prepariamo `/results` di
# proprietà dell'utente. Nota per Linux/CI: quando si monta un bind mount host
# `./infra/eval/results:/results`, assicurarsi che la cartella host sia
# scrivibile da UID 10001 (in CI eseguiamo `chmod 777 infra/eval/results`).
RUN adduser -D -H -u 10001 evaluser \
    && mkdir -p /results \
    && chown -R 10001:10001 /results

WORKDIR /app

# Copiamo lo script di valutazione e il dataset di ground truth.
COPY eval/run_benchmark.py /app/run_benchmark.py
COPY benchmark/dataset.json /app/dataset.json

# Valori predefiniti sovrascrivibili da `docker-compose.yml`.
ENV GATEWAY_URL=http://gateway:8080/mcp \
    DATASET_PATH=/app/dataset.json \
    OUTPUT_DIR=/results

# Esecuzione con utente non privilegiato.
USER evaluser

# Flag `-u` per log immediati su stdout durante `docker compose run`.
CMD ["python", "-u", "/app/run_benchmark.py"]
