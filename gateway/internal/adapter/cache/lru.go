// Package cacheadapter implements mediation.Cache with an in-memory LRU.
package cacheadapter

import (
	"container/list"
	"sync"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

// ASSUNZIONE: la chiave è mediation.CacheKey{Fingerprint, DetectorVersion}.
// Se nel tuo ports.go è diversa, adatta qui e nei test.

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
	order *list.List       // fronte = più recente
	items map[mediation.CacheKey]*list.Element
}

// New: max <= 0 viene portato a 1 (mai cache illimitata); ttl == 0 = nessuna scadenza.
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

func (c *LRU) Get(k mediation.CacheKey) (domain.Verdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[k]
	if !ok {
		return domain.Verdict{}, false
	}
	e := el.Value.(*entry)
	if !e.expires.IsZero() && !c.now().Before(e.expires) {
		c.remove(el) // scaduta: trattala come miss
		return domain.Verdict{}, false
	}
	c.order.MoveToFront(el)
	return cloneVerdict(e.verdict), true
}

func (c *LRU) Put(k mediation.CacheKey, v domain.Verdict) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var exp time.Time
	if c.ttl > 0 {
		exp = c.now().Add(c.ttl)
	}
	if el, ok := c.items[k]; ok {
		e := el.Value.(*entry)
		e.verdict, e.expires = cloneVerdict(v), exp
		c.order.MoveToFront(el)
		return
	}
	c.items[k] = c.order.PushFront(&entry{key: k, verdict: cloneVerdict(v), expires: exp})
	if c.order.Len() > c.max {
		c.remove(c.order.Back()) // espelli il meno recente
	}
}

// Len serve ai test.
func (c *LRU) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

func (c *LRU) remove(el *list.Element) {
	c.order.Remove(el)
	delete(c.items, el.Value.(*entry).key)
}

func cloneVerdict(v domain.Verdict) domain.Verdict {
	if v.Reasons != nil {
		v.Reasons = append([]string(nil), v.Reasons...)
	}
	return v
}
