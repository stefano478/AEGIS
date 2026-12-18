# syntax=docker/dockerfile:1
# La direttiva sopra deve restare alla riga 1 per abilitare il parser BuildKit.

# =============================================================================
# Dockerfile condiviso per le controfigure (stub) di `control` e `backend`
#
# Perché un unico Dockerfile per 4 servizi (`detection`, `policy`, `audit`,
# `mcp-backend`)?
# Tutti gli stub usano esclusivamente la libreria standard di Python
# (`http.server`, nessuna dipendenza `pip`): costruire una sola immagine base
# riduce i tempi di build, evita duplicazioni e massimizza il riutilizzo dei
# layer Docker. Il singolo script da avviare viene poi scelto dal campo
# `command` di ciascun servizio in `docker-compose.yml`.
# =============================================================================

# Immagine Python ufficiale su Alpine Linux: molto leggera (~50 MB) e completa
# di tutta la stdlib necessaria a eseguire gli stub HTTP.
FROM python:3.12-alpine

# Creiamo un utente non-root dedicato (`stub`) per applicare il principio del
# minimo privilegio anche nei container di supporto/test:
# - -D       : disabilita la password (nessun login interattivo)
# - -H       : non crea una home directory superflua
# - -u 10001 : UID fisso non privilegiato.
RUN adduser -D -H -u 10001 stub

# Directory di lavoro ordinata in cui risiedono gli script degli stub.
WORKDIR /app

# Copiamo in un unico layer tutti gli script Python delle controfigure così
# l'immagine risultante può essere condivisa da tutti e quattro i servizi.
COPY detector_stub.py policy_stub.py audit_stub.py mcp_backend_stub.py /app/

# Eseguiamo il processo come utente non privilegiato `stub` invece di `root`.
USER stub

# Comando di default (sovrascritto da `docker-compose.yml` per ogni servizio):
# il flag `-u` disabilita il buffering di stdout/stderr così i log dei container
# sono visibili immediatamente con `docker compose logs`.
CMD ["python", "-u", "/app/detector_stub.py"]
