# syntax=docker/dockerfile:1
# La direttiva sopra deve restare alla riga 1 per abilitare il parser BuildKit.

# =============================================================================
# Dockerfile temporaneo per il Gateway Stub
#
# Perché esiste un Dockerfile separato per `gateway_stub`?
# Finché `gateway/cmd/gateway/main.go` non espone un server HTTP persistente,
# questo container mantiene il servizio `gateway` attivo sulla porta 8080 per i
# test di isolamento di rete. Tenerlo separato permette di passare al binario Go
# reale (`gateway/Dockerfile`) modificando solo il blocco `build` del servizio
# `gateway` in `docker-compose.yml`, senza toccare il resto dello stack.
# =============================================================================

# Immagine Python leggera su Alpine Linux (gli stub usano solo la stdlib).
FROM python:3.12-alpine

# - `apk add --no-cache curl`: installa `curl` senza lasciare cache locale, così
#   `infra/scripts/verify_isolation.sh` può eseguire sonde HTTP pulite dal
#   container `gateway` verso le reti interne `backend` e `control`.
# - `adduser -D -H -u 10001 stub`: crea un utente non-root senza password né
#   home directory (principio del minimo privilegio).
RUN apk add --no-cache curl \
    && adduser -D -H -u 10001 stub

# Directory di lavoro dedicata allo stub del gateway.
WORKDIR /app

# Copia lo script HTTP minimale che risponde a `GET /health` sulla porta 8080.
COPY gateway_stub.py /app/gateway_stub.py

# Avvia il server con privilegi ridotti (utente `stub`, non `root`).
USER stub

# Documenta la porta HTTP su cui il gateway stub resta in ascolto.
EXPOSE 8080

# Esegue Python in modalità unbuffered (`-u`) per rendere immediati i log su
# stdout/stderr, usando la forma exec JSON per una corretta gestione di SIGTERM.
CMD ["python", "-u", "/app/gateway_stub.py"]
