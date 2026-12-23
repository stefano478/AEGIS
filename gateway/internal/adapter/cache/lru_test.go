package cacheadapter

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

func testKey(fp, detVer string) mediation.CacheKey {
	return mediation.CacheKey{
		Fingerprint:     domain.Fingerprint(fp),
		DetectorVersion: detVer,
	}
}

func testVerdict(detVer string, reasons ...string) domain.Verdict {
	return domain.Verdict{
		DetectorVersion: detVer,
		Reasons:         reasons,
	}
}

func TestLRU_PutGetAndMiss(t *testing.T) {
	ctx := context.Background()
	c := New(4, 0)

	k := testKey("sha256:aaa", "v1")
	if _, ok := c.Get(ctx, k); ok {
		t.Fatal("expected cache miss on empty cache")
	}

	want := testVerdict("v1", "clean")
	c.Put(ctx, k, want)
	if c.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", c.Len())
	}

	got, ok := c.Get(ctx, k)
	if !ok {
		t.Fatal("expected cache hit")
	}
	if got.DetectorVersion != want.DetectorVersion || !slices.Equal(got.Reasons, want.Reasons) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestLRU_KeyIncludesDetectorVersion(t *testing.T) {
	ctx := context.Background()
	c := New(4, 0)

	kV1 := testKey("sha256:same", "v1")
	kV2 := testKey("sha256:same", "v2")
	c.Put(ctx, kV1, testVerdict("v1", "old"))
	c.Put(ctx, kV2, testVerdict("v2", "new"))

	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", c.Len())
	}
	got1, ok := c.Get(ctx, kV1)
	if !ok || got1.DetectorVersion != "v1" || !slices.Equal(got1.Reasons, []string{"old"}) {
		t.Fatalf("kV1 got (%+v, %v), want v1/old", got1, ok)
	}
	got2, ok := c.Get(ctx, kV2)
	if !ok || got2.DetectorVersion != "v2" || !slices.Equal(got2.Reasons, []string{"new"}) {
		t.Fatalf("kV2 got (%+v, %v), want v2/new", got2, ok)
	}
}

func TestLRU_MaxClampedToOne(t *testing.T) {
	ctx := context.Background()
	k1 := testKey("sha256:1", "v1")
	k2 := testKey("sha256:2", "v1")

	for _, max := range []int{0, -1, -100} {
		t.Run(fmt.Sprintf("max=%d", max), func(t *testing.T) {
			c := New(max, 0)
			c.Put(ctx, k1, testVerdict("v1", "first"))
			c.Put(ctx, k2, testVerdict("v1", "second"))

			if c.Len() != 1 {
				t.Fatalf("Len() = %d, want 1", c.Len())
			}
			if _, ok := c.Get(ctx, k1); ok {
				t.Fatal("expected k1 to be evicted")
			}
			if _, ok := c.Get(ctx, k2); !ok {
				t.Fatal("expected k2 to remain cached")
			}
		})
	}
}

func TestLRU_EvictsLeastRecentlyUsed(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	c := New(2, 10*time.Second)
	c.now = func() time.Time { return base }

	k1 := testKey("sha256:1", "v1")
	k2 := testKey("sha256:2", "v1")
	k3 := testKey("sha256:3", "v1")

	c.Put(ctx, k1, testVerdict("v1", "1"))
	c.Put(ctx, k2, testVerdict("v1", "2"))

	// Get(k1) porta k1 in testa: ora k2 è la meno recente.
	if _, ok := c.Get(ctx, k1); !ok {
		t.Fatal("expected hit on k1")
	}

	c.Put(ctx, k3, testVerdict("v1", "3"))

	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", c.Len())
	}
	if _, ok := c.Get(ctx, k2); ok {
		t.Fatal("expected k2 (LRU) to be evicted")
	}
	if _, ok := c.Get(ctx, k1); !ok {
		t.Fatal("expected k1 to remain cached")
	}
	if _, ok := c.Get(ctx, k3); !ok {
		t.Fatal("expected k3 to be cached")
	}
}

func TestLRU_UpdateExistingRefreshesOrderAndTTL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	base := now

	c := New(2, 10*time.Second)
	c.now = func() time.Time { return now }

	k1 := testKey("sha256:1", "v1")
	k2 := testKey("sha256:2", "v1")
	k3 := testKey("sha256:3", "v1")

	c.Put(ctx, k1, testVerdict("v1", "old")) // scade a +10s
	now = base.Add(6 * time.Second)
	c.Put(ctx, k2, testVerdict("v1", "2")) // scade a +16s

	now = base.Add(7 * time.Second)
	c.Put(ctx, k1, testVerdict("v1", "updated")) // rinnova scadenza a +17s e sposta in testa
	c.Put(ctx, k3, testVerdict("v1", "3"))       // nessuna scadenza ancora: espelle k2

	if _, ok := c.Get(ctx, k2); ok {
		t.Fatal("expected k2 to be evicted after k1 refresh")
	}

	// Oltre la scadenza originale (+10s), ma prima della nuova (+17s).
	now = base.Add(11 * time.Second)
	got, ok := c.Get(ctx, k1)
	if !ok || !slices.Equal(got.Reasons, []string{"updated"}) {
		t.Fatalf("k1 got (%+v, %v), want updated verdict hit", got, ok)
	}

	// Scadenza esatta rinnovata (+17s).
	now = base.Add(17 * time.Second)
	if _, ok := c.Get(ctx, k1); ok {
		t.Fatal("expected k1 to expire at refreshed TTL")
	}
}

func TestLRU_TTLExpirationBoundary(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	base := now

	c := New(4, 5*time.Minute)
	c.now = func() time.Time { return now }

	k := testKey("sha256:ttl", "v1")
	c.Put(ctx, k, testVerdict("v1", "ok"))

	now = base.Add(5*time.Minute - time.Nanosecond)
	if _, ok := c.Get(ctx, k); !ok {
		t.Fatal("expected hit 1ns before expiration")
	}

	now = base.Add(5 * time.Minute)
	if _, ok := c.Get(ctx, k); ok {
		t.Fatal("expected miss at exact expiration boundary")
	}
	if c.Len() != 0 {
		t.Fatalf("Len() = %d, want 0 after lazy removal", c.Len())
	}
}

func TestLRU_NoExpirationWhenTTLNonPositive(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	for _, ttl := range []time.Duration{0, -5 * time.Second} {
		t.Run(fmt.Sprintf("ttl=%s", ttl), func(t *testing.T) {
			now := base
			c := New(2, ttl)
			c.now = func() time.Time { return now }

			k := testKey("sha256:perm", "v1")
			c.Put(ctx, k, testVerdict("v1", "forever"))

			now = base.Add(24 * time.Hour)
			if _, ok := c.Get(ctx, k); !ok {
				t.Fatalf("expected entry with ttl=%s not to expire", ttl)
			}
		})
	}
}

func TestLRU_PutPurgesExpiredEvenWhenAtFront(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	base := now

	c := New(2, 10*time.Second)
	c.now = func() time.Time { return now }

	k1 := testKey("sha256:1", "v1")
	k2 := testKey("sha256:2", "v1")
	k3 := testKey("sha256:3", "v1")

	c.Put(ctx, k1, testVerdict("v1", "1")) // scade a +10s
	now = base.Add(5 * time.Second)
	c.Put(ctx, k2, testVerdict("v1", "2")) // scade a +15s

	// Get(k1) sposta k1 in testa senza rinnovarne la scadenza:
	// ordine lista [k1 (scade prima), k2 (scade dopo)].
	now = base.Add(6 * time.Second)
	if _, ok := c.Get(ctx, k1); !ok {
		t.Fatal("expected hit on k1 before expiration")
	}

	// A +11s k1 è scaduta (pur essendo in testa), mentre k2 è ancora valida (in coda).
	now = base.Add(11 * time.Second)
	c.Put(ctx, k3, testVerdict("v1", "3"))

	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", c.Len())
	}
	if _, ok := c.Get(ctx, k1); ok {
		t.Fatal("expected expired k1 to be purged")
	}
	if _, ok := c.Get(ctx, k2); !ok {
		t.Fatal("expected still-valid k2 to survive eviction")
	}
	if _, ok := c.Get(ctx, k3); !ok {
		t.Fatal("expected newly inserted k3 to be cached")
	}
}

func TestLRU_VerdictReasonsClonedAndNilPreserved(t *testing.T) {
	ctx := context.Background()
	c := New(4, 0)

	// 1) Isolamento dalle mutazioni del chiamante dopo Put e dopo Get.
	kMut := testKey("sha256:mut", "v1")
	orig := []string{"r1", "r2"}
	c.Put(ctx, kMut, testVerdict("v1", orig...))
	orig[0] = "mutated_after_put"

	got1, ok := c.Get(ctx, kMut)
	if !ok {
		t.Fatal("expected hit on kMut")
	}
	if !slices.Equal(got1.Reasons, []string{"r1", "r2"}) {
		t.Fatalf("cache polluted after Put mutation: got %v", got1.Reasons)
	}
	got1.Reasons[1] = "mutated_after_get"

	got2, ok := c.Get(ctx, kMut)
	if !ok {
		t.Fatal("expected second hit on kMut")
	}
	if !slices.Equal(got2.Reasons, []string{"r1", "r2"}) {
		t.Fatalf("cache polluted after Get mutation: got %v", got2.Reasons)
	}

	// 2) slices.Clone preserva la differenza tra nil e slice vuota non-nil.
	kNil := testKey("sha256:nil", "v1")
	kEmpty := testKey("sha256:empty", "v1")
	c.Put(ctx, kNil, domain.Verdict{DetectorVersion: "v1", Reasons: nil})
	c.Put(ctx, kEmpty, domain.Verdict{DetectorVersion: "v1", Reasons: []string{}})

	gotNil, ok := c.Get(ctx, kNil)
	if !ok || gotNil.Reasons != nil {
		t.Fatalf("kNil got (%#v, %v), want nil Reasons", gotNil.Reasons, ok)
	}
	gotEmpty, ok := c.Get(ctx, kEmpty)
	if !ok || gotEmpty.Reasons == nil || len(gotEmpty.Reasons) != 0 {
		t.Fatalf("kEmpty got (%#v, %v), want non-nil empty Reasons", gotEmpty.Reasons, ok)
	}
}

func TestLRU_CanceledContext(t *testing.T) {
	bg := context.Background()
	canceled, cancel := context.WithCancel(bg)
	cancel()

	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	base := now
	c := New(2, 10*time.Second)
	c.now = func() time.Time { return now }

	k1 := testKey("sha256:1", "v1")
	k2 := testKey("sha256:2", "v1")
	k3 := testKey("sha256:3", "v1")

	// Put con ctx cancellato non inserisce nulla.
	c.Put(canceled, k1, testVerdict("v1", "ignored"))
	if c.Len() != 0 {
		t.Fatalf("Len() = %d, want 0 after canceled Put", c.Len())
	}

	// Get con ctx cancellato ritorna miss senza promuovere k1 nell'ordine LRU.
	c.Put(bg, k1, testVerdict("v1", "1"))
	c.Put(bg, k2, testVerdict("v1", "2"))
	if _, ok := c.Get(canceled, k1); ok {
		t.Fatal("expected miss on canceled Get")
	}
	c.Put(bg, k3, testVerdict("v1", "3"))
	if _, ok := c.Get(bg, k1); ok {
		t.Fatal("expected k1 to stay LRU and be evicted")
	}
	if _, ok := c.Get(bg, k2); !ok {
		t.Fatal("expected k2 to stay cached")
	}

	// Get con ctx cancellato non rimuove voci scadute prima di una Get valida.
	now = base.Add(11 * time.Second)
	if _, ok := c.Get(canceled, k2); ok {
		t.Fatal("expected miss on canceled Get for expired entry")
	}
	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2 (canceled Get must not mutate cache)", c.Len())
	}
	if _, ok := c.Get(bg, k2); ok {
		t.Fatal("expected miss on expired k2 with valid ctx")
	}
	if c.Len() != 1 {
		t.Fatalf("Len() = %d, want 1 after lazy removal with valid ctx", c.Len())
	}
}

func TestLRU_ConcurrentAccess(t *testing.T) {
	const (
		maxEntries = 32
		goroutines = 8
		iters      = 200
	)
	ctx := context.Background()
	c := New(maxEntries, 50*time.Millisecond)

	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				k := testKey(fmt.Sprintf("sha256:%d-%d", id%4, i%40), "v1")
				c.Put(ctx, k, testVerdict("v1", "r1", "r2"))
				if got, ok := c.Get(ctx, k); ok && len(got.Reasons) > 0 {
					got.Reasons[0] = "caller_mutation"
				}
				if c.Len() > maxEntries {
					t.Errorf("Len() = %d exceeded max %d", c.Len(), maxEntries)
				}
			}
		}(g)
	}
	wg.Wait()
}
