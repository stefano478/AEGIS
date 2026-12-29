# syntax=docker/dockerfile:1
# La direttiva sopra deve restare alla riga 1: abilita la sintassi moderna di
# BuildKit (es. cache avanzata e gestione ottimizzata degli stage multi-stage).

# =============================================================================
# AEGIS Gateway — Dockerfile multi-stage di produzione (Go)
#
# Obiettivo: compilare il binario Go del gateway in un ambiente completo di
# toolchain e copiare nell'immagine finale SOLO l'eseguibile statico risultante.
# In questo modo l'immagine di runtime resta leggerissima (~10-15 MB) e priva
# di compilatore o strumenti superflui, riducendo la superficie d'attacco.
# =============================================================================

# Versione di Go parametrizzata tramite build-arg: il default rispecchia la
# versione dichiarata in gateway/go.mod (go 1.27.2), ma può essere sovrascritto
# in fase di build con `--build-arg GO_VERSION=...` senza modificare il file.
ARG GO_VERSION=1.27.2

# --- Stage 1: Build (compilazione) -------------------------------------------
# Usiamo l'immagine ufficiale Go su Alpine Linux come ambiente di compilazione
# temporaneo (`AS builder`): tutto ciò che installiamo qui verrà scartato nello
# stage finale.
FROM golang:${GO_VERSION}-alpine AS builder

# Directory di lavoro isolata per i sorgenti del modulo Go.
WORKDIR /src

# Installiamo i certificati delle Certification Authority (CA) senza salvare
# l'indice locale di apk (`--no-cache`) per verificare connessioni TLS durante
# il download dei moduli Go.
RUN apk add --no-cache ca-certificates

# Copiamo prima solo `go.mod` e `go.sum` ed eseguiamo `go mod download`:
# sfruttiamo la layer cache di Docker così, se cambia solo il codice sorgente
# ma non le dipendenze, questo layer viene riutilizzato senza riscaricare nulla.
COPY go.mod go.sum ./
RUN go mod download

# Ora copiamo il resto dei sorgenti del modulo e compiliamo il binario finale:
# - CGO_ENABLED=0 : produce un binario completamente statico (nessuna dipendenza
#                   da librerie C di sistema come musl o glibc).
# - GOOS=linux    : garantisce la compilazione per container Linux anche se la
#                   build parte da host macOS/Windows.
# - -trimpath     : rimuove i percorsi del filesystem locale dal binario per
#                   build più riproducibili e pulite.
# - -ldflags="-s -w": elimina tabella dei simboli (-s) e informazioni DWARF di
#                     debug (-w) riducendo sensibilmente la dimensione finale.
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/aegis-gateway ./cmd/gateway

# --- Stage 2: Runtime (immagine finale) --------------------------------------
# Ripartiamo da un'immagine Alpine minimale e fissata alla versione 3.21 per
# garantire riproducibilità delle build nel tempo.
FROM alpine:3.21 AS runtime

# Installiamo i certificati CA (necessari per connessioni TLS) e `curl` (usato
# dall'healthcheck Docker e da `verify_isolation.sh`), creiamo l'utente non-root
# dedicato `aegis` (UID 10001) e predisponiamo `/data` di proprietà di `aegis`:
# quando Docker monta il volume named `gateway_audit:/data` la prima volta,
# eredita i permessi di `/data` dall'immagine evitando `permission denied` sulla
# scrittura di `AEGIS_AUDIT_PATH=/data/gateway-audit.jsonl`.
RUN apk add --no-cache ca-certificates curl \
    && adduser -D -H -u 10001 aegis \
    && mkdir -p /data \
    && chown -R 10001:10001 /data

WORKDIR /app

# Importiamo dallo stage `builder` esclusivamente il binario compilato.
COPY --from=builder /out/aegis-gateway /usr/local/bin/aegis-gateway

# Eseguiamo il processo come utente non privilegiato `aegis` invece di `root`.
USER aegis

# Documenta la porta su cui il gateway ascolta all'interno della rete Docker
# (NOTA: `EXPOSE` è informativo; la pubblicazione verso l'host avviene tramite
# `ports` in docker-compose.yml).
EXPOSE 8080

# Usiamo la forma exec (array JSON) per avviare il binario direttamente come
# PID 1 senza shell intermedia, così il processo riceve correttamente i segnali
# POSIX (SIGTERM/SIGINT) per uno spegnimento ordinato.
ENTRYPOINT ["/usr/local/bin/aegis-gateway"]
