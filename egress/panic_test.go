package egress

import (
	"context"
	"net/http"
	"testing"
	"time"
)

type panicTransport struct{ entered, release chan struct{} }

func (p panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	p.entered <- struct{}{}
	<-p.release
	panic("boom")
}

// A panic in the shared request must reach its waiters as an error, free the host
// slots and leave nothing cached.
func TestSharedCallPanicReleasesWaiters(t *testing.T) {
	g := New(Profile{Name: "test", RPS: 1000, Burst: 100, MaxPerHost: 1, MaxGlobal: 1, CacheTTL: time.Minute})
	p := panicTransport{make(chan struct{}, 8), make(chan struct{})}
	tr := g.Transport("test", p)
	errs := make(chan error, 2)
	get := func() {
		ctx, cancel := context.WithTimeout(task("1"), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://app.example.com/", nil)
		_, err := tr.RoundTrip(req)
		errs <- err
	}
	go get()
	<-p.entered // the leader is in flight
	go get()
	time.Sleep(50 * time.Millisecond) // let the second caller join
	close(p.release)
	for range 2 {
		select {
		case err := <-errs:
			if err == nil {
				t.Fatal("want an error from a panicked call")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a caller is stuck after the panic")
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.flights) != 0 {
		t.Fatalf("%d flights left, want none", len(g.flights))
	}
	if len(g.hosts) != 1 || len(g.global) != 0 {
		t.Fatalf("hosts=%d global slots=%d, want 1 and 0", len(g.hosts), len(g.global))
	}
	for key, h := range g.hosts {
		if len(h.slots) != 0 || h.inflight != 0 {
			t.Fatalf("%s: the panicked request kept its slots", key)
		}
	}
}
