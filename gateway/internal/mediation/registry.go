package mediation

import (
	"maps"
	"sync"
	"sync/atomic"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
)

// RegistryEntry lega il nome esposto al backend e all'impronta approvata nel Flusso A.
type RegistryEntry struct {
	Backend     string
	Fingerprint domain.Fingerprint
}

// Registry mantiene lo snapshot immutabile dei tool approvati.
// Letture lock-free (atomic.Pointer); scritture serializzate (mu) con epoca di revoca.
type Registry struct {
	mu       sync.Mutex
	revEpoch uint64
	current  atomic.Pointer[map[string]RegistryEntry]
}

func NewRegistry() *Registry {
	r := &Registry{}
	empty := map[string]RegistryEntry{}
	r.current.Store(&empty)
	return r
}

// Epoch restituisce l'epoca corrente delle revoche; va letta PRIMA di ListTools
// nel Flusso A e passata a Replace.
func (r *Registry) Epoch() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revEpoch
}

// Replace sostituisce in blocco il catalogo con una copia difensiva, solo se nessuna
// revoca (es. rug pull) è avvenuta da baseEpoch in poi.
func (r *Registry) Replace(approved map[string]RegistryEntry, baseEpoch uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revEpoch != baseEpoch {
		return false
	}
	cp := make(map[string]RegistryEntry, len(approved))
	maps.Copy(cp, approved)
	r.current.Store(&cp)
	return true
}

// Revoke rimuove un singolo tool se la sua impronta nel registro coincide ancora con
// expectedFP (così non cancella una versione diversa già ri-approvata) e avanza revEpoch.
func (r *Registry) Revoke(name string, expectedFP domain.Fingerprint) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := *r.current.Load()
	entry, ok := cur[name]
	if !ok || entry.Fingerprint != expectedFP {
		return false
	}
	next := maps.Clone(cur)
	delete(next, name)
	r.revEpoch++
	r.current.Store(&next)
	return true
}

// Lookup restituisce l'entry approvata per name.
func (r *Registry) Lookup(name string) (RegistryEntry, bool) {
	entry, ok := (*r.current.Load())[name]
	return entry, ok
}
