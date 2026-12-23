// Package cacheadapter implements mediation.Cache with an in-memory LRU.
package cacheadapter

import (
	"container/list"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

type entry struct {
	key     mediation.CacheKey
	verdict domain.Verdict
	expires time.Time // zero value = nessuna scadenza
}

type LRU struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	now   func() time.Time // iniettabile nei test
	order *list.List       // fronte = più recente (ordine LRU, NON ordine di scadenza)
	items map[mediation.CacheKey]*list.Element
}

// Verifica a compile-time che *LRU soddisfi mediation.Cache.
var _ mediation.Cache = (*LRU)(nil)

// New: max <= 0 viene portato a 1 (mai cache illimitata); ttl <= 0 = nessuna scadenza.
func New(max int, ttl time.Duration) *LRU {
	if max <= 0 {
		max = 1
	}
	return &LRU{
		max:   max,
		ttl:   ttl,
		now:   time.Now,
		order: list.New(),
		items: make(map[mediation.CacheKey]*list.Element, max),
	}
}

func (c *LRU) Get(ctx context.Context, k mediation.CacheKey) (domain.Verdict, bool) {
	if ctx.Err() != nil {
		return domain.Verdict{}, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[k]
	if !ok {
		return domain.Verdict{}, false
	}
	e := el.Value.(*entry)
	if isExpired(e, c.now()) {
		c.remove(el) // scaduta: trattala come miss
		return domain.Verdict{}, false
	}
	c.order.MoveToFront(el)
	return cloneVerdict(e.verdict), true
}

func (c *LRU) Put(ctx context.Context, k mediation.CacheKey, v domain.Verdict) {
	if ctx.Err() != nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	var exp time.Time
	if c.ttl > 0 {
		exp = now.Add(c.ttl)
	}
	if el, ok := c.items[k]; ok {
		e := el.Value.(*entry)
		e.verdict, e.expires = cloneVerdict(v), exp
		c.order.MoveToFront(el)
		return
	}
	if c.order.Len() >= c.max {
		// Se c'è un TTL, elimina prima le voci scadute così non viene espulsa
		// una voce ancora valida solo perché meno recente di una già spirata.
		if c.ttl > 0 {
			c.purgeExpired(now)
		}
		if c.order.Len() >= c.max {
			c.remove(c.order.Back()) // espelli il meno recente tra quelli ancora validi
		}
	}
	c.items[k] = c.order.PushFront(&entry{key: k, verdict: cloneVerdict(v), expires: exp})
}

// Len serve ai test. Può includere voci già scadute non ancora rimosse da Get o Put.
func (c *LRU) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// purgeExpired rimuove tutte le voci scadute presenti nella lista.
// Non ci si ferma al primo elemento valido in coda perché Get sposta gli elementi
// in testa senza rinnovare expires (TTL fisso dalla scrittura, non sliding):
// una voce vicina al fronte può quindi scadere prima di una in coda.
func (c *LRU) purgeExpired(now time.Time) {
	for el := c.order.Back(); el != nil; {
		prev := el.Prev()
		if isExpired(el.Value.(*entry), now) {
			c.remove(el)
		}
		el = prev
	}
}

func (c *LRU) remove(el *list.Element) {
	c.order.Remove(el)
	delete(c.items, el.Value.(*entry).key)
}

func isExpired(e *entry, now time.Time) bool {
	return !e.expires.IsZero() && !now.Before(e.expires)
}

func cloneVerdict(v domain.Verdict) domain.Verdict {
	v.Reasons = slices.Clone(v.Reasons)
	return v
}
