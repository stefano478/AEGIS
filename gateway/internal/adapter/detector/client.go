// Package detectoradapter implementa la porta mediation.Detector parlando HTTP con il
// Detection Service (contratto v1 §3). È un ADAPTER nel senso esagonale: traduce tra il
// linguaggio del dominio (domain.Tool, domain.Verdict) e quello del filo (JSON), e tiene
// fuori dal core qualsiasi dettaglio di rete.
//
// Principio guida: la risposta del servizio è un INPUT NON FIDATO. Ogni campo viene
// controllato prima di diventare un domain.Verdict, e ogni anomalia diventa un errore che
// il core trasforma in un verdetto sintetico UNKNOWN (G3), quindi in un rifiuto.
package detectoradapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/adapter/wire"
	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

const (
	// Una risposta valida pesa poche centinaia di byte. Oltre 1 MiB è un'anomalia:
	// senza limite, un servizio difettoso (o compromesso) potrebbe esaurire la memoria
	// del gateway.
	maxResponseBytes = 1 << 20

	maxVersionLen = 128

	defaultStartupTimeout = 30 * time.Second
	defaultInitialBackoff = 200 * time.Millisecond
	maxBackoff            = 2 * time.Second
	attemptTimeout        = 2 * time.Second // timeout della singola GET /v1/version all'avvio
	defaultIdleConns      = 16
)

// Config raccoglie i parametri dell'adapter. Valori a zero = default.
type Config struct {
	BaseURL        string        // es. "http://detection:8000"
	StartupTimeout time.Duration // tempo massimo per ottenere la versione all'avvio
	InitialBackoff time.Duration // primo intervallo tra i tentativi (raddoppia fino a 2 s)
	// Connessioni inattive da tenere aperte verso il servizio: allinearla a maxConcurrency.
	MaxIdleConnsPerHost int
}

// Client implementa mediation.Detector.
type Client struct {
	baseURL string
	http    *http.Client
	log     *slog.Logger

	// version è letta a OGNI evaluate (è parte della chiave di cache) e può essere
	// aggiornata da goroutine diverse: un atomic.Pointer la rende sicura senza mutex e
	// rende Version() una lettura in memoria, senza rete.
	version atomic.Pointer[string]
}

// VersionSnapshot identifica una versione osservata localmente. Due snapshot
// differiscono anche dopo una transizione A → B → A.
type VersionSnapshot struct {
	value *string
}

// VersionSnapshot restituisce l'identità in memoria della versione corrente.
func (c *Client) VersionSnapshot() VersionSnapshot {
	return VersionSnapshot{value: c.version.Load()}
}

// Verifica a compile-time che *Client soddisfi la porta: se la porta cambia e l'adapter
// non viene aggiornato, la compilazione fallisce qui e non a runtime.
var _ mediation.Detector = (*Client)(nil)

// New crea il client e ottiene la detector_version con retry e backoff esponenziale.
// Fallisce se il servizio non risponde entro StartupTimeout: meglio un gateway che non
// parte (visibile subito) di uno che parte e nega tutto in silenzio (fail-closed, ma
// invisibile).
func New(ctx context.Context, cfg Config, log *slog.Logger) (*Client, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("detector: invalid base URL %q", cfg.BaseURL)
	}
	if log == nil {
		log = slog.Default()
	}
	startup := cfg.StartupTimeout
	if startup <= 0 {
		startup = defaultStartupTimeout
	}
	backoff := cfg.InitialBackoff
	if backoff <= 0 {
		backoff = defaultInitialBackoff
	}
	idle := cfg.MaxIdleConnsPerHost
	if idle <= 0 {
		idle = defaultIdleConns
	}

	// Si clona il transport di default (proxy, keep-alive, HTTP/2) cambiando solo il pool
	// di connessioni. Niente http.Client.Timeout: la scadenza di ogni richiesta arriva dal
	// context (dctx di evaluate), così errors.Is(err, context.DeadlineExceeded) funziona.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = idle

	c := &Client{
		baseURL: strings.TrimRight(cfg.BaseURL, "/"),
		log:     log,
		http: &http.Client{
			Transport: tr,
			// Non si seguono i redirect: un servizio interno non ne ha motivo, e seguirli
			// permetterebbe di dirottare la richiesta verso un altro host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}

	sctx, cancel := context.WithTimeout(ctx, startup)
	defer cancel()
	for attempt := 1; ; attempt++ {
		actx, acancel := context.WithTimeout(sctx, attemptTimeout)
		v, err := c.fetchVersion(actx)
		acancel()
		if err == nil {
			c.version.Store(&v)
			log.Info("detector reachable", "version", v, "attempts", attempt)
			return c, nil
		}
		log.Warn("detector version not available yet", "attempt", attempt, "error", err)

		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-sctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("detector: no version after %d attempts: %w", attempt, err)
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// Version restituisce la detector_version corrente. Lettura in memoria, nessuna rete:
// evaluate la chiama per ogni tool.
func (c *Client) Version() string {
	if v := c.version.Load(); v != nil {
		return *v
	}
	return ""
}

// Refresh rilegge /v1/version. Utile da chiamare periodicamente (o a inizio discovery)
// per accorgersi di un riavvio del Detection con regole, soglie o modello diversi PRIMA
// di servire verdetti vecchi dalla cache.
func (c *Client) Refresh(ctx context.Context) error {
	v, err := c.fetchVersion(ctx)
	if err != nil {
		return err
	}
	c.noteVersion(v)
	return nil
}

// Classify implementa mediation.Detector: POST /v1/classify.
func (c *Client) Classify(ctx context.Context, t domain.Tool) (domain.Verdict, error) {
	payload, err := json.Marshal(classifyRequest{
		SchemaVersion: wire.SchemaVersion,
		Descriptor:    wire.DescriptorFromTool(t),
	})
	if err != nil {
		// Un valore non serializzabile è un nostro difetto, non un guasto del servizio.
		return domain.Verdict{}, fmt.Errorf("detector: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/classify", bytes.NewReader(payload))
	if err != nil {
		return domain.Verdict{}, fmt.Errorf("detector: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	body, status, err := c.do(req)
	if err != nil {
		return domain.Verdict{}, err
	}

	switch status {
	case http.StatusOK:
		// si prosegue con la validazione
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		// 503 detector_unavailable: modello non ancora caricato. 502/504: intermediari.
		return domain.Verdict{}, fmt.Errorf("%w: HTTP %d error_code=%q",
			mediation.ErrDetectorUnavailable, status, errorCode(body))
	default:
		// 400 significa che la NOSTRA richiesta viola il contratto; 500 è un guasto interno.
		// Nessuno dei due è "indisponibilità": reason code generico detector_error.
		return domain.Verdict{}, fmt.Errorf("detector: HTTP %d error_code=%q", status, errorCode(body))
	}

	var resp classifyResponse
	if err := decodeJSON(body, &resp); err != nil {
		return domain.Verdict{}, fmt.Errorf("%w: %v", mediation.ErrDetectorInvalidResponse, err)
	}
	verdict, err := resp.toDomain()
	if err != nil {
		return domain.Verdict{}, fmt.Errorf("%w: %v", mediation.ErrDetectorInvalidResponse, err)
	}

	// Il verdetto porta la versione del detector che lo ha prodotto: è la fonte più
	// aggiornata, quindi la usiamo per tenere allineata Version().
	c.noteVersion(verdict.DetectorVersion)
	return verdict, nil
}

// noteVersion aggiorna la versione nota se è cambiata. Il confronto con la chiave di cache
// usata da evaluate (e il conseguente "non cacheare") è fatto dal chiamante, in service.go.
func (c *Client) noteVersion(v string) {
	cur := c.version.Load()
	if cur != nil && *cur == v {
		return
	}
	old := ""
	if cur != nil {
		old = *cur
	}
	// CompareAndSwap: se un'altra goroutine ha già aggiornato, non la sovrascriviamo.
	if c.version.CompareAndSwap(cur, &v) {
		c.log.Warn("detector version changed", "old", old, "new", v)
	}
}

// fetchVersion esegue GET /v1/version e valida la risposta.
func (c *Client) fetchVersion(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/version", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	body, status, err := c.do(req)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		switch status {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return "", fmt.Errorf("%w: HTTP %d", mediation.ErrDetectorUnavailable, status)
		}
		return "", fmt.Errorf("HTTP %d", status)
	}
	var r struct {
		DetectorVersion *string `json:"detector_version"`
	}
	if err := decodeJSON(body, &r); err != nil {
		return "", fmt.Errorf("%w: %v", mediation.ErrDetectorInvalidResponse, err)
	}
	if r.DetectorVersion == nil || *r.DetectorVersion == "" || len(*r.DetectorVersion) > maxVersionLen {
		return "", fmt.Errorf("%w: invalid detector_version", mediation.ErrDetectorInvalidResponse)
	}
	return *r.DetectorVersion, nil
}

// do esegue la richiesta e legge il corpo con un limite di dimensione.
// Classifica gli errori di trasporto: ogni errore di rete avvolge ErrDetectorUnavailable
// E l'errore originale (due %w). Così errors.Is riconosce sia "servizio non raggiungibile"
// sia, quando c'è, context.DeadlineExceeded, che detectorFailureReason controlla per primo.
func (c *Client) do(req *http.Request) ([]byte, int, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", mediation.ErrDetectorUnavailable, err)
	}
	defer resp.Body.Close()

	// Si legge al più maxResponseBytes+1 byte: il byte in più basta a capire che il
	// corpo è troppo grande senza caricarlo tutto.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("%w: reading body: %w", mediation.ErrDetectorUnavailable, err)
	}
	if len(body) > maxResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("%w: body larger than %d bytes",
			mediation.ErrDetectorInvalidResponse, maxResponseBytes)
	}
	return body, resp.StatusCode, nil
}

// --- Tipi del filo (privati: solo questo adapter conosce la forma esatta di classify) ---

type classifyRequest struct {
	SchemaVersion int             `json:"schema_version"`
	Descriptor    wire.Descriptor `json:"descriptor"`
}

// classifyResponse usa puntatori per distinguere "campo assente" da "valore zero":
// un score assente non deve diventare 0.0 (cioè "perfettamente benigno").
type classifyResponse struct {
	SchemaVersion *int        `json:"schema_version"`
	Verdict       *verdictDTO `json:"verdict"`
}

type verdictDTO struct {
	Label           *string   `json:"label"`
	Score           *float64  `json:"score"`
	ReasonCodes     *[]string `json:"reason_codes"` // *[]: assente/null (nil) distinto da [] (vuoto)
	DetectorVersion *string   `json:"detector_version"`
}

// toDomain valida TUTTO prima di costruire il Verdict. Le regole sono quelle del
// contratto §2.3 e §6 punto 3: ogni violazione è una risposta non valida.
func (r classifyResponse) toDomain() (domain.Verdict, error) {
	if r.SchemaVersion == nil || *r.SchemaVersion != wire.SchemaVersion {
		return domain.Verdict{}, errors.New("missing or unsupported schema_version")
	}
	d := r.Verdict
	if d == nil || d.Label == nil || d.Score == nil || d.ReasonCodes == nil || d.DetectorVersion == nil {
		return domain.Verdict{}, errors.New("verdict has missing fields")
	}

	label, ok := domain.ParseLabel(*d.Label) // conversione esatta, default sicuro (G5)
	if !ok {
		return domain.Verdict{}, fmt.Errorf("unknown label %q", *d.Label)
	}
	score := *d.Score
	if math.IsNaN(score) || score < 0 || score > 1 {
		return domain.Verdict{}, fmt.Errorf("score %v outside [0, 1]", score)
	}
	for _, rc := range *d.ReasonCodes {
		if rc == "" { // un null dentro l'array diventa "" nel decoder: viene colto qui
			return domain.Verdict{}, errors.New("empty reason code")
		}
	}
	ver := *d.DetectorVersion
	if ver == "" || len(ver) > maxVersionLen {
		return domain.Verdict{}, errors.New("invalid detector_version")
	}

	return domain.Verdict{
		Label:           label,
		Score:           score,
		Reasons:         append([]string(nil), *d.ReasonCodes...), // copia: non si condivide memoria con il decoder
		DetectorVersion: ver,
	}, nil
}

// decodeJSON decodifica UN SOLO valore JSON e rifiuta i dati residui. I campi sconosciuti
// sono tollerati di proposito (contratto §8: il servizio può aggiungere campi senza
// rompere il gateway). Le chiavi duplicate non vengono rilevate: Go tiene l'ultima, ed è
// accettabile perché qui ci si fida dei campi solo dopo la validazione sopra.
func decodeJSON(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// errorCode estrae, se c'è, error_code dal corpo di un errore. Si logga solo quello, e
// troncato: il messaggio libero arriva da un servizio esterno e non va riversato nei log.
func errorCode(body []byte) string {
	var e struct {
		ErrorCode string `json:"error_code"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	if len(e.ErrorCode) > 64 {
		return e.ErrorCode[:64]
	}
	return e.ErrorCode
}
