package mcpadapter

import (
	"errors"
	// "gateway/internal/domain"
	// "github.com/modelcontextprotocol/go-sdk/mcp"
)

// NOTE: Dichiarazione degli errori
var (
	ErrNilInput      = errors.New("cannot map nil input")
	ErrMissingToolID = errors.New("tool name is required")
	//TODO: In caso di aggiunta di nuove sentinelle
)

//IMPORTANT: FLUSSO A (SCOPERTA tools/list), in questo punto entrano dati non fidati
//Restituisce un descrittore con tutto il contentuto, oppure uno degli errori esplicitati sopra

// --- Direzione (SDK -> Domain), --- Passaggio (Backend -> Gateway)
