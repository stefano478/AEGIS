package mediation

import (
	"sync/atomic"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

// REGISTRY: Elenco dei tool approvati nell'ultima scoperta
// scritto dal flusso A e letto in B
type Registry struct {
	current atomic.Pointer[map[string]domain.Fingerprint]
}

func NewRegistry() *Registry {
	r := &Registry{}
	empty := map[string]domain.Fingerprint{}
	r.current.Store(&empty)
	return r
}

// REPLACE: va a sostituire l'intero elenco in blocco
// TODO: Inserire un meccanismo di copia della mappa ricevuta in modo che il chiamante non possa modificarla
func (r *Registry) Replace(approved map[string]domain.Fingerprint) {
	r.current.Store(&approved)
}

// LOOKUP: Tool approvato ma con quale impronta?
func (r *Registry) Lookup(name string) (domain.Fingerprint, bool) {
	fp, ok := (*r.current.Load())[name]
	return fp, ok
}
