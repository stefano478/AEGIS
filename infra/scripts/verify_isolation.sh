#!/usr/bin/env bash
# =============================================================================
# AEGIS — Script di verifica dell'isolamento di rete e della non-bypassability
#
# Verifica automaticamente la topologia delle 3 reti Docker (`edge`, `backend`,
# `control`) eseguendo sonde HTTP dall'interno dei container:
#   (a) agent-probe (rete `edge`)   DEVE      raggiungere gateway:8080/health
#   (b) agent-probe (rete `edge`)   NON DEVE  raggiungere mcp-backend, detection,
#                                             policy, audit (testato sia tramite
#                                             hostname DNS sia tramite IP diretto)
#   (c) gateway (tutte e 3 le reti) DEVE      raggiungere mcp-backend (`backend`)
#                                             e detection, policy, audit (`control`)
#
# Esce con codice 0 solo se tutte le verifiche passano; codice 1 altrimenti
# (comportamento compatibile con pipeline CI/CD).
# =============================================================================

# Modalità strict di Bash per intercettare subito eventuali anomalie:
# - `-e`          : interrompe lo script se un comando fallisce inattesamente
# - `-u`          : tratta l'uso di variabili non definite come errore
# - `-o pipefail` : propaga il fallimento di qualsiasi comando in una pipeline
set -euo pipefail

# Su Windows con Git Bash (MSYS2), evita la conversione automatica dei percorsi
# POSIX (es. `/bin/sh`) in percorsi Windows quando vengono passati a `docker`.
# Su Linux e macOS questa variabile non ha alcun effetto.
export MSYS_NO_PATHCONV=1

# Ricava il percorso assoluto dello script e risale alla radice della repo:
# in questo modo lo script funziona indipendentemente dalla directory corrente
# da cui viene invocato.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE_FILE="${REPO_ROOT}/docker-compose.yml"

# Array di comando per invocare Docker Compose sempre sul file corretto,
# preservando il quoting anche in presenza di spazi nei percorsi.
# `COMPOSE_TEST` include il profilo `test` necessario per gestire `agent-probe`.
COMPOSE=(docker compose -f "${COMPOSE_FILE}")
COMPOSE_TEST=(docker compose -f "${COMPOSE_FILE}" --profile test)

# Timeout (in secondi) per ogni tentativo HTTP: abbastanza breve da non
# rallentare i test negativi (quando i pacchetti vengono droppati/bloccati),
# ma sufficiente a far rispondere i servizi locali sani.
CONNECT_TIMEOUT=3
PASS_COUNT=0
FAIL_COUNT=0
# Flag di stato: vale 1 solo se questo script ha avviato `agent-probe` e quindi
# deve preoccuparsi di rimuoverlo al termine.
STARTED_PROBE=0

# Abilita i colori ANSI solo se stdout è collegato a un terminale interattivo
# (`-t 1`), evitando sequenze di escape sporche nei log di CI o file rediretti.
if [[ -t 1 ]]; then
  GREEN='\033[0;32m'
  RED='\033[0;31m'
  CYAN='\033[0;36m'
  YELLOW='\033[1;33m'
  RESET='\033[0m'
else
  GREEN=''
  RED=''
  CYAN=''
  YELLOW=''
  RESET=''
fi

# Helper di reporting: aggiornano i contatori globali e stampano esiti uniformi.
pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf "${GREEN}[PASS]${RESET} %s\n" "$1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf "${RED}[FAIL]${RESET} %s\n" "$1"
}

section() {
  printf "\n${CYAN}=== %s ===${RESET}\n" "$1"
}

# Funzione di pulizia registrata con `trap ... EXIT`: viene eseguita sempre
# all'uscita dello script (sia in caso di successo sia di errore), rimuovendo
# `agent-probe` solo se era stato avviato temporaneamente da questo script.
cleanup() {
  if [[ "${STARTED_PROBE}" -eq 1 ]]; then
    printf "\n${YELLOW}[INFO]${RESET} Stopping temporary agent-probe container...\n"
    "${COMPOSE_TEST[@]}" rm -sf agent-probe >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# Helper di rete: esegue una richiesta HTTP GET dall'interno del container
# indicato e restituisce exit code 0 solo per risposte HTTP 2xx.
# - `-T` disabilita l'allocazione dello pseudo-TTY (necessario in script/CI).
# - `curl -sf`: `-s` silenzioso, `-f` fallisce (exit != 0) su errori HTTP 4xx/5xx.
# - Per servizi diversi da `agent-probe` (es. `gateway`) usa `curl` se presente
#   e ripiega su `wget` di BusyBox: così lo script continuerà a funzionare anche
#   quando `gateway` userà l'immagine Alpine del binario Go senza `curl`.
probe_http() {
  local service="$1"
  local url="$2"
  if [[ "${service}" == "agent-probe" ]]; then
    "${COMPOSE_TEST[@]}" exec -T agent-probe \
      curl -sf --connect-timeout "${CONNECT_TIMEOUT}" --max-time "${CONNECT_TIMEOUT}" "${url}" >/dev/null 2>&1
  else
    "${COMPOSE[@]}" exec -T "${service}" \
      /bin/sh -c "if command -v curl >/dev/null 2>&1; then curl -sf --connect-timeout ${CONNECT_TIMEOUT} --max-time ${CONNECT_TIMEOUT} '${url}'; else wget -qO- -T ${CONNECT_TIMEOUT} '${url}'; fi" >/dev/null 2>&1
  fi
}

# Helper di ispezione: ricava l'indirizzo IP interno del container di un
# servizio tramite `docker inspect`. Serve nella sezione (b) per dimostrare che
# `agent-probe` non riesce a raggiungere i servizi interni neppure conoscendone
# direttamente l'IP (isolamento L3 reale, non solo mancata risoluzione DNS).
get_service_ip() {
  local service="$1"
  local cid
  cid="$("${COMPOSE[@]}" ps -q "${service}" 2>/dev/null | head -n 1)"
  if [[ -z "${cid}" ]]; then
    return 1
  fi
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "${cid}" \
    | awk '{print $1}'
}

# -----------------------------------------------------------------------------
# Pre-flight: verifica che lo stack base sia attivo e prepara `agent-probe`
# -----------------------------------------------------------------------------
section "Pre-flight checks"

# Controlla che tutti e 5 i container principali siano in stato `running`; se ne
# manca anche uno, interrompe subito con un messaggio chiaro invece di produrre
# falsi positivi nei test di irraggiungibilità.
for svc in gateway detection policy audit mcp-backend; do
  cid="$("${COMPOSE[@]}" ps -q --status running "${svc}" 2>/dev/null || true)"
  if [[ -z "${cid}" ]]; then
    printf "${RED}[ERROR]${RESET} Service '%s' is not running.\n" "${svc}"
    printf "        Start the stack first with: docker compose up -d --build\n"
    exit 1
  fi
done
printf "${GREEN}[OK]${RESET}   Core services are running (gateway, detection, policy, audit, mcp-backend).\n"

# Se `agent-probe` non è già in esecuzione, lo avvia al volo con `--no-deps`
# (evitando di ricreare/toccare gli altri servizi) e imposta `STARTED_PROBE=1`
# affinché venga pulito automaticamente a fine script.
if [[ -z "$("${COMPOSE_TEST[@]}" ps -q --status running agent-probe 2>/dev/null || true)" ]]; then
  printf "${YELLOW}[INFO]${RESET} Starting agent-probe container (profile: test)...\n"
  "${COMPOSE_TEST[@]}" up -d --no-deps agent-probe >/dev/null
  STARTED_PROBE=1
fi

# -----------------------------------------------------------------------------
# (a) Verifica positiva: `agent-probe` (rete `edge`) -> `gateway:8080/health`
# -----------------------------------------------------------------------------
section "(a) Edge -> Gateway reachability (expected: ALLOW)"

# Esegue fino a 5 tentativi distanziati di 1s per tollerare il breve intervallo
# di bootstrap nel caso in cui lo script venga lanciato subito dopo `compose up`.
GATEWAY_OK=0
for _ in 1 2 3 4 5; do
  if probe_http "agent-probe" "http://gateway:8080/health"; then
    GATEWAY_OK=1
    break
  fi
  sleep 1
done

if [[ "${GATEWAY_OK}" -eq 1 ]]; then
  pass "agent-probe (edge) reached http://gateway:8080/health"
else
  fail "agent-probe (edge) could NOT reach http://gateway:8080/health"
fi

# -----------------------------------------------------------------------------
# (b) Verifica negativa: `agent-probe` (`edge`) NON deve raggiungere i servizi
#     su `backend` o `control` (prova di non-bypassability)
# -----------------------------------------------------------------------------
section "(b) Edge -> Internal services isolation / non-bypassability (expected: BLOCK)"

ISOLATED_TARGETS=(
  "mcp-backend:9000"
  "detection:8001"
  "policy:8181"
  "audit:8002"
)

for target in "${ISOLATED_TARGETS[@]}"; do
  # Estrae nome del servizio e porta dalla stringa `servizio:porta`.
  svc="${target%%:*}"
  port="${target##*:}"
  url="http://${target}/health"

  # 1. Controllo via hostname: verifica che il DNS di Docker sulla rete `edge`
  #    non esponga i servizi delle reti `backend` e `control` (e che non vi sia
  #    raggiungibilità). Qui il fallimento della sonda HTTP è il risultato ATTESO.
  if probe_http "agent-probe" "${url}"; then
    fail "agent-probe (edge) BYPASSED isolation and reached ${url}"
  else
    pass "agent-probe (edge) blocked from ${url} (hostname)"
  fi

  # 2. Controllo via IP diretto: dimostra l'isolamento reale a livello IP (L3),
  #    confermando che nemmeno un attaccante che conosca o indovini l'IP del
  #    container interno riesce ad aggirare il gateway.
  ip="$(get_service_ip "${svc}" || true)"
  if [[ -n "${ip}" ]]; then
    ip_url="http://${ip}:${port}/health"
    if probe_http "agent-probe" "${ip_url}"; then
      fail "agent-probe (edge) BYPASSED isolation via direct IP ${ip_url} (${svc})"
    else
      pass "agent-probe (edge) blocked from ${ip_url} (${svc} direct IP)"
    fi
  fi
done

# -----------------------------------------------------------------------------
# (c) Verifica positiva: `gateway` (su `edge`, `backend`, `control`) DEVE
#     raggiungere sia `mcp-backend` sia tutti i servizi del control plane
# -----------------------------------------------------------------------------
section "(c) Gateway -> Backend & Control reachability (expected: ALLOW)"

# Ogni voce segue il formato `servizio:porta:rete` per chiarezza nei log.
GATEWAY_TARGETS=(
  "mcp-backend:9000:backend"
  "detection:8001:control"
  "policy:8181:control"
  "audit:8002:control"
)

for entry in "${GATEWAY_TARGETS[@]}"; do
  IFS=':' read -r svc port net <<< "${entry}"
  url="http://${svc}:${port}/health"

  if probe_http "gateway" "${url}"; then
    pass "gateway reached ${url} (network: ${net})"
  else
    fail "gateway could NOT reach ${url} (network: ${net})"
  fi
done

# -----------------------------------------------------------------------------
# Riepilogo finale ed exit code
# -----------------------------------------------------------------------------
printf "\n=====================================================\n"
printf "Isolation Verification Summary: ${GREEN}%d passed${RESET}, ${RED}%d failed${RESET}\n" "${PASS_COUNT}" "${FAIL_COUNT}"
printf "=====================================================\n"

# Restituisce 1 se almeno una verifica è fallita, così eventuali script o CI
# che invocano `verify_isolation.sh` rilevano subito la violazione.
if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
exit 0
