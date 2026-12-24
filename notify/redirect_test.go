package notify

import (
	"net/http"
	"net/url"
	"testing"
)

func mustReq(t *testing.T, raw string) *http.Request {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return &http.Request{URL: u, Host: u.Host}
}

// nit: a same-host https→http redirect must be refused (the delivery URL carries
// credentials, so a downgrade would leak them over plaintext).
func TestNotifyCheckRedirect(t *testing.T) {
	cases := []struct {
		name    string
		from    string
		to      string
		wantErr bool
	}{
		{"https→http same host refused", "https://hooks.example.com/a", "http://hooks.example.com/b", true},
		{"https→https same host allowed", "https://hooks.example.com/a", "https://hooks.example.com/b", false},
		{"http→http same host allowed", "http://hooks.example.com/a", "http://hooks.example.com/b", false},
		{"http→https same host allowed (upgrade)", "http://hooks.example.com/a", "https://hooks.example.com/b", false},
		{"cross-host refused", "https://hooks.example.com/a", "https://evil.example.org/b", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			via := []*http.Request{mustReq(t, c.from)}
			err := notifyCheckRedirect(mustReq(t, c.to), via)
			if (err != nil) != c.wantErr {
				t.Fatalf("%s → %s: err=%v wantErr=%v", c.from, c.to, err, c.wantErr)
			}
		})
	}
}
