# syntax=docker/dockerfile:1
# La direttiva sopra deve restare alla riga 1 per abilitare il parser BuildKit.

# =============================================================================
# Dockerfile per i server MCP realistici di benchmark (`mcp-honest` e
# `mcp-poisoned`) sulla rete Docker interna `backend`.
#
# Perché in `docker-compose.yml` il `build.context` è `./infra`?
# Il dataset `infra/benchmark/dataset.json` è un'unica fonte di verità condivisa
# tra i server MCP e i futuri script di valutazione: usando `./infra` come
# contesto di build possiamo copiare sia `mcp_servers/mcp_server.py` sia
# `benchmark/dataset.json` senza duplicare file nel repository.
#
# Entrambi i servizi (`mcp-honest` e `mcp-poisoned`) condividono la stessa
# immagine `aegis-mcp-server:local` e cambiano comportamento solo tramite le
# variabili d'ambiente `SERVER_ROLE`, `PORT` e `PAGE_SIZE`.
# =============================================================================

# Immagine Python 3.12 ufficiale su Alpine Linux: leggera e priva di dipendenze
# esterne (`mcp_server.py` usa solo la stdlib).
FROM python:3.12-alpine

# Creiamo un utente non-root dedicato (`mcpuser`, UID 10001) per il principio
# del minimo privilegio: anche un server MCP "poisoned" gira senza privilegi.
RUN adduser -D -H -u 10001 mcpuser

# Directory applicativa contenente server e dataset di benchmark.
WORKDIR /app

# Copiamo lo script del server MCP e il dataset di benchmark in sola lettura
# rispetto all'utente `mcpuser` (rimangono di proprietà `root:root` con permessi
# di lettura per tutti, impedendo modifiche a runtime).
COPY mcp_servers/mcp_server.py /app/mcp_server.py
COPY benchmark/dataset.json /app/dataset.json

# Valori predefiniti sovrascritti da `docker-compose.yml` per ciascuna istanza.
ENV SERVER_ROLE=honest \
    DATASET_PATH=/app/dataset.json \
    PORT=9001 \
    PAGE_SIZE=5

# Avvio con utente non privilegiato.
USER mcpuser

# Esegue Python in modalità unbuffered (`-u`) per log immediati in Docker.
CMD ["python", "-u", "/app/mcp_server.py"]
