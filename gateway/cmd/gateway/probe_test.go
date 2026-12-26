package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
)

var quiet = slog.New(slog.DiscardHandler)

type fakePinger struct {
	calls atomic.Int32
	fn    func(n int) error
}

func (f *fakePinger) Ping(context.Context) error {
	return f.fn(int(f.calls.Add(1)))
}

func listenLocal(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, "http://" + ln.Addr().String() + "/mcp"
}

func TestTransportProbe_PingThenStickyTCPFallback(t *testing.T) {
	ln, url := listenLocal(t)
	fp := &fakePinger{fn: func(int) error { return fmt.Errorf("x: %w", mcpadapter.ErrPingUnsupported) }}
	p := newTransportProbe("b", fp, url, "2025-11-25", quiet)

	if p.useTCP {
		t.Fatal("old protocol must start with ping")
	}
	for i := 0; i < 3; i++ {
		if err := p.probe(context.Background()); err != nil {
			t.Fatalf("probe #%d = %v, want nil (TCP up)", i, err)
		}
	}
	if got := fp.calls.Load(); got != 1 {
		t.Fatalf("Ping called %d times, want exactly 1 (sticky fallback)", got)
	}
	_ = ln.Close()
	if err := p.probe(context.Background()); err == nil {
		t.Fatal("probe after listener close = nil, want dial error")
	}
}

func TestTransportProbe_NewProtocolUsesTCPOnly(t *testing.T) {
	_, url := listenLocal(t)
	fp := &fakePinger{fn: func(int) error { t.Error("Ping must not be called"); return nil }}
	p := newTransportProbe("b", fp, url, "2026-07-28", quiet)
	if !p.useTCP || !p.usable() {
		t.Fatalf("useTCP=%v usable=%v", p.useTCP, p.usable())
	}
	if err := p.probe(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTransportProbe_PingErrorsAreNotUnsupported(t *testing.T) {
	boom := errors.New("connection reset")
	p := newTransportProbe("b", &fakePinger{fn: func(int) error { return boom }}, "http://127.0.0.1:1/mcp", "2025-11-25", quiet)
	if err := p.probe(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	if p.useTCP {
		t.Fatal("transport error must not switch to TCP")
	}
}

func TestBackendHealth_DedupAndCheck(t *testing.T) {
	h := newBackendHealth(2, quiet)
	if err := h.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.reportDown("mcp-b", "session_closed", errors.New("eof"))
	h.reportDown("mcp-b", "health_probe", errors.New("dup"))
	h.reportDown("mcp-a", "health_probe", nil)

	var got []string
	for len(got) < 2 {
		select {
		case e := <-h.Down():
			got = append(got, e.Error())
		case <-time.After(time.Second):
			t.Fatalf("only %d errors delivered: %v", len(got), got)
		}
	}
	select {
	case e := <-h.Down():
		t.Fatalf("duplicate report delivered: %v", e)
	default:
	}
	if !strings.Contains(got[0], `"mcp-b" disconnected (session_closed): eof`) ||
		!strings.Contains(got[1], `"mcp-a" disconnected (health_probe)`) {
		t.Fatalf("unexpected errors: %v", got)
	}
	err := h.Check(context.Background())
	if err == nil || err.Error() != "backend MCP disconnected: mcp-a, mcp-b" {
		t.Fatalf("Check = %v", err)
	}
}

func TestBackendHealth_StopSuppressesReports(t *testing.T) {
	h := newBackendHealth(1, quiet)
	h.stop()
	h.reportDown("x", "session_closed", nil)
	if err := h.Check(context.Background()); err != nil {
		t.Fatalf("Check after stop = %v, want nil", err)
	}
	select {
	case e := <-h.Down():
		t.Fatalf("unexpected %v", e)
	default:
	}
}

func TestStartBackendProbes_OnlyFailingBackendGoesDown(t *testing.T) {
	h := newBackendHealth(2, quiet)
	var wg sync.WaitGroup
	ctx, cancel := context.WithCancel(context.Background())
	good := &fakePinger{fn: func(int) error { return nil }}
	bad := &fakePinger{fn: func(int) error { return errors.New("refused") }}

	startBackendProbes(ctx, &wg, probeConfig{Interval: 5 * time.Millisecond, Timeout: 50 * time.Millisecond, Failures: 2},
		[]probedBackend{
			{ID: "good", URL: "http://127.0.0.1:1/mcp", Client: good, Protocol: "2025-11-25"},
			{ID: "bad", URL: "http://127.0.0.1:1/mcp", Client: bad, Protocol: "2025-11-25"},
		}, h, quiet)

	select {
	case e := <-h.Down():
		if !strings.Contains(e.Error(), `"bad" disconnected (health_probe)`) || strings.Contains(e.Error(), "good") {
			t.Fatalf("unexpected: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bad backend never reported down")
	}
	cancel()
	wg.Wait()
	if err := h.Check(context.Background()); err == nil || strings.Contains(err.Error(), "good") {
		t.Fatalf("Check = %v", err)
	}
}

func TestStartBackendProbes_DisabledAndUnusable(t *testing.T) {
	h := newBackendHealth(1, quiet)
	var wg sync.WaitGroup
	fp := &fakePinger{fn: func(int) error { t.Error("must not probe"); return nil }}

	startBackendProbes(context.Background(), &wg, probeConfig{Interval: 0, Timeout: time.Second, Failures: 1},
		[]probedBackend{{ID: "b", URL: "http://127.0.0.1:1/mcp", Client: fp, Protocol: "2025-11-25"}}, h, quiet)

	// protocollo senza ping + URL senza schema/host valido => sonda non utilizzabile
	startBackendProbes(context.Background(), &wg, probeConfig{Interval: time.Millisecond, Timeout: time.Second, Failures: 1},
		[]probedBackend{{ID: "b", URL: "ftp://example.com/mcp", Client: fp, Protocol: "2026-07-28"}}, h, quiet)
	wg.Wait()
	time.Sleep(20 * time.Millisecond)
}

func TestIsProtocolWithoutPing(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		{"", false},
		{"not-a-date", false},
		{"2024-11-05", false},
		{"2025-11-25", false},
		{"2026-07-27", false},
		{"2026-07-28", true},
		{"2026-10-01", true},
	}
	for _, tc := range cases {
		if got := isProtocolWithoutPing(tc.version); got != tc.want {
			t.Errorf("isProtocolWithoutPing(%q) = %v, want %v", tc.version, got, tc.want)
		}
	}
}

func TestTCPTargetForURL(t *testing.T) {
	cases := []struct {
		name    string
		rawURL  string
		want    string
		wantErr bool
	}{
		{"http explicit port", "http://127.0.0.1:9001/mcp", "127.0.0.1:9001", false},
		{"http default port", "http://example.com/mcp", "example.com:80", false},
		{"https default port", "https://example.com/mcp", "example.com:443", false},
		{"ipv6 explicit port", "http://[::1]:9001/mcp", "[::1]:9001", false},
		{"ipv6 default port", "http://[::1]/mcp", "[::1]:80", false},
		{"unsupported scheme", "ftp://example.com/mcp", "", true},
		{"missing host", "http://", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tcpTargetForURL(tc.rawURL)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("tcpTargetForURL(%q) err = nil, want error", tc.rawURL)
				}
				return
			}
			if err != nil {
				t.Fatalf("tcpTargetForURL(%q) unexpected err = %v", tc.rawURL, err)
			}
			if got != tc.want {
				t.Fatalf("tcpTargetForURL(%q) = %q, want %q", tc.rawURL, got, tc.want)
			}
		})
	}
}

func TestRunBackendProbe(t *testing.T) {
	t.Run("recovers after transient failures below threshold", func(t *testing.T) {
		err1 := errors.New("fail-1")
		err2 := errors.New("fail-2")
		err3 := errors.New("fail-3")
		err4 := errors.New("fail-4")
		err5 := errors.New("fail-5")
		seq := []error{err1, err2, nil, err3, err4, err5}

		var (
			calls    atomic.Int32
			failures []int
			recovers []int
			downErr  error
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runBackendProbe(
				context.Background(),
				5*time.Millisecond,
				100*time.Millisecond,
				3,
				func(context.Context) error {
					idx := int(calls.Add(1)) - 1
					if idx < len(seq) {
						return seq[idx]
					}
					return errors.New("unexpected extra probe")
				},
				probeHooks{
					onFailure: func(consecutive int, _ error) {
						failures = append(failures, consecutive)
					},
					onRecover: func(previous int) {
						recovers = append(recovers, previous)
					},
					onDown: func(err error) {
						downErr = err
					},
				},
			)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runBackendProbe did not stop after reaching failure threshold")
		}

		if got := calls.Load(); got != int32(len(seq)) {
			t.Fatalf("probe calls = %d, want %d", got, len(seq))
		}
		if !slices.Equal(failures, []int{1, 2, 1, 2}) {
			t.Fatalf("failure counts = %v, want [1 2 1 2]", failures)
		}
		if !slices.Equal(recovers, []int{2}) {
			t.Fatalf("recovers = %v, want [2]", recovers)
		}
		if !errors.Is(downErr, err5) {
			t.Fatalf("downErr = %v, want %v", downErr, err5)
		}
	})

	t.Run("timeout counts as probe failure", func(t *testing.T) {
		var downErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			runBackendProbe(
				context.Background(),
				5*time.Millisecond,
				30*time.Millisecond,
				1,
				func(pctx context.Context) error {
					<-pctx.Done()
					return pctx.Err()
				},
				probeHooks{
					onDown: func(err error) {
						downErr = err
					},
				},
			)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runBackendProbe did not exit after probe timeout")
		}
		if !errors.Is(downErr, context.DeadlineExceeded) {
			t.Fatalf("downErr = %v, want context.DeadlineExceeded", downErr)
		}
	})

	t.Run("unsupported error stops probe without failure or down", func(t *testing.T) {
		var (
			unsupported atomic.Bool
			failCalled  atomic.Bool
			downCalled  atomic.Bool
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runBackendProbe(
				context.Background(),
				5*time.Millisecond,
				100*time.Millisecond,
				1,
				func(context.Context) error {
					return fmt.Errorf("wrap: %w", mcpadapter.ErrPingUnsupported)
				},
				probeHooks{
					onUnsupported: func(error) { unsupported.Store(true) },
					onFailure:     func(int, error) { failCalled.Store(true) },
					onDown:        func(error) { downCalled.Store(true) },
				},
			)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runBackendProbe did not stop on ErrPingUnsupported")
		}
		if !unsupported.Load() || failCalled.Load() || downCalled.Load() {
			t.Fatalf("unexpected hooks: unsupported=%v fail=%v down=%v",
				unsupported.Load(), failCalled.Load(), downCalled.Load())
		}
	})

	t.Run("context cancellation exits without marking backend down", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var (
			failCalled atomic.Bool
			downCalled atomic.Bool
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runBackendProbe(
				ctx,
				5*time.Millisecond,
				500*time.Millisecond,
				1,
				func(pctx context.Context) error {
					cancel()
					<-pctx.Done()
					return pctx.Err()
				},
				probeHooks{
					onFailure: func(int, error) { failCalled.Store(true) },
					onDown:    func(error) { downCalled.Store(true) },
				},
			)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runBackendProbe did not exit promptly after context cancel")
		}
		if failCalled.Load() || downCalled.Load() {
			t.Fatalf("canceled probe must not report failure/down: fail=%v down=%v",
				failCalled.Load(), downCalled.Load())
		}
	})

	t.Run("invalid parameters return immediately", func(t *testing.T) {
		noop := func(context.Context) error { return nil }
		runBackendProbe(context.Background(), 0, time.Second, 1, noop, probeHooks{})
		runBackendProbe(context.Background(), time.Second, 0, 1, noop, probeHooks{})
		runBackendProbe(context.Background(), time.Second, time.Second, 0, noop, probeHooks{})
		runBackendProbe(context.Background(), time.Second, time.Second, 1, nil, probeHooks{})
	})
}
