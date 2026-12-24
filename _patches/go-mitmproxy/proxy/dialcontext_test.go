package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
)

// M-6 (artex patch): a DIRECT upstream dial (no upstream proxy configured) must
// go through the custom dialer installed via SetDialContext, so the artex host
// gate applies to the HTTP recording proxy exactly as it does to the SOCKS5 and
// transparent listeners. A nil dialer falls back to the plain net.Dialer.
func TestGetUpstreamConnUsesDialContext(t *testing.T) {
	p, err := NewProxy(&Options{Addr: ":0", SslInsecure: true})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	// Force a DIRECT dial: no upstream proxy for the request.
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return nil, nil })

	var gotNetwork, gotAddr string
	sentinel := errors.New("sentinel dialer reached")
	p.SetDialContext(func(_ context.Context, network, addr string) (net.Conn, error) {
		gotNetwork, gotAddr = network, addr
		return nil, sentinel
	})

	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "192.0.2.5"}}
	_, err = p.getUpstreamConn(context.Background(), req)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected the custom dialer to be used, err=%v", err)
	}
	if gotNetwork != "tcp" || gotAddr != "192.0.2.5:80" {
		t.Fatalf("dialer called with network=%q addr=%q, want tcp 192.0.2.5:80", gotNetwork, gotAddr)
	}

	// Clearing the dialer restores the default path (no sentinel error).
	p.SetDialContext(nil)
	if _, err := p.getUpstreamConn(context.Background(), req); errors.Is(err, sentinel) {
		t.Fatal("expected the sentinel dialer to be cleared")
	}
}
