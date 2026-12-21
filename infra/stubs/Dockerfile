# syntax=docker/dockerfile:1
# La direttiva sopra deve restare alla riga 1 per abilitare il parser BuildKit.

# =============================================================================
# Dockerfile condiviso per gli stub Python del control plane (`detection`,
# `evaluator`) allineati a `contracts/CONTRACT-v1.md`.
#
# Perché un unico Dockerfile per `detection` ed `evaluator`?
# Entrambi gli stub temporanei usano esclusivamente la libreria standard di
# Python (`http.server`, `sqlite3`, `urllib.request`, `hashlib`), senza
# dipendenze esterne. Costruire un'unica immagine leggera `aegis-stubs:local`
# accelera il build e lascia a `docker-compose.yml` la scelta dello script via
# `command`. Quando `detection/` e `security-components/` saranno mergiati,
# ogni servizio punterà al proprio Dockerfile reale.
# =============================================================================

# Immagine Python 3.12 ufficiale su Alpine Linux: compatta e sicura.
FROM python:3.12-alpine

# Creiamo l'utente non-root `stub` (UID 10001) e predisponiamo le directory dei
# volumi (`/data` per SQLite/audit JSONL di Evaluator e `/cache/huggingface`
# per Detection) già di proprietà di `stub`.
# Nota didattica: quando Docker inizializza un volume named vuoto montato su
# `/data`, copia i permessi della directory dall'immagine, evitando errori
# `PermissionError` in scrittura da utente non privilegiato.
RUN adduser -D -H -u 10001 stub \
    && mkdir -p /data /cache/huggingface \
    && chown -R 10001:10001 /data /cache/huggingface

# Directory di lavoro dedicata agli script degli stub.
WORKDIR /app

# Copiamo gli stub allineati al contratto v1 (OPA usa l'immagine ufficiale e i
# server MCP hanno il proprio Dockerfile dedicato in `infra/mcp_servers/`).
COPY detector_stub.py evaluator_stub.py /app/

# Eseguiamo sempre i processi con privilegi ridotti (non root).
USER stub

# Comando predefinito (sovrascritto da `docker-compose.yml` per servizio):
# `-u` disabilita il buffering di stdout/stderr per log immediati.
CMD ["python", "-u", "/app/detector_stub.py"]
