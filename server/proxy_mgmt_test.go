package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProxyProfilesNeverLeakCredentialsAndTogglePreservesSecret(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM settings WHERE key IN ('global_proxy','global_proxy_enabled','proxy_profiles')`)
	})

	const secretPass = "super-secret-vpn-pass-9988"
	const secretUser = "vpnuser77"
	rawURL := "socks5://" + secretUser + ":" + secretPass + "@vpn.example.net:1080"

	// Save and activate profile.
	resp := request("POST", "/api/proxy/profiles", `{"name":"Test VPN","url":"`+rawURL+`","notes":"NL node","activate":true}`)
	if resp.Code != 200 {
		t.Fatalf("POST /api/proxy/profiles HTTP %d: %s", resp.Code, resp.Body.String())
	}
	body := resp.Body.String()
	if strings.Contains(body, secretPass) || strings.Contains(body, secretUser) {
		t.Fatalf("proxy profile response leaked credentials: %s", body)
	}
	if !strings.Contains(body, "socks5://vpn.example.net:1080") {
		t.Fatalf("expected credential-free host_hint in response: %s", body)
	}

	var list struct {
		Profiles []proxyProfileDTO `json:"profiles"`
		Enabled  bool              `json:"enabled"`
		ProxySet bool              `json:"proxy_set"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Profiles) != 1 || !list.Profiles[0].Active || !list.Profiles[0].HasAuth || !list.Enabled || !list.ProxySet {
		t.Fatalf("unexpected payload: %+v", list)
	}

	// Non-destructive pause via global_proxy_enabled=false must keep saved credentials!
	rPause := request("PUT", "/api/settings", `{"global_proxy_enabled":false}`)
	if rPause.Code != 200 {
		t.Fatalf("pause HTTP %d: %s", rPause.Code, rPause.Body.String())
	}
	if s.m.GlobalProxy() != "" {
		t.Fatalf("expected active GlobalProxy() == \"\" when paused, got %q", s.m.GlobalProxy())
	}
	if s.m.GlobalProxySaved() != rawURL {
		t.Fatalf("expected GlobalProxySaved() to preserve credentials across pause")
	}

	// Resume via global_proxy_enabled=true.
	rResume := request("PUT", "/api/settings", `{"global_proxy_enabled":true}`)
	if rResume.Code != 200 {
		t.Fatalf("resume HTTP %d: %s", rResume.Code, rResume.Body.String())
	}
	if s.m.GlobalProxy() != rawURL {
		t.Fatalf("expected GlobalProxy() restored on resume")
	}

	// Delete profile cleanly.
	rDel := request("DELETE", "/api/proxy/profiles/"+list.Profiles[0].ID, "")
	if rDel.Code != 200 {
		t.Fatalf("delete HTTP %d: %s", rDel.Code, rDel.Body.String())
	}
}

func TestProxyTestConnectionDirectAndScrubsErrors(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.42"}`))
	}))
	defer srv.Close()

	orig := proxyTestEndpoint
	proxyTestEndpoint = srv.URL
	t.Cleanup(func() { proxyTestEndpoint = orig })

	resp := request("POST", "/api/proxy/test", `{"mode":"direct"}`)
	if resp.Code != 200 {
		t.Fatalf("test HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var out struct {
		OK       bool   `json:"ok"`
		IP       string `json:"ip"`
		ViaProxy bool   `json:"via_proxy"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.IP != "203.0.113.42" || out.ViaProxy {
		t.Fatalf("unexpected direct test result: %+v", out)
	}

	// Scrubbing check on unreachable proxy with embedded secret.
	const secret = "secret-token-xyz"
	respErr := request("POST", "/api/proxy/test", `{"proxy":"http://user:`+secret+`@127.0.0.1:1"}`)
	if respErr.Code != 200 {
		t.Fatalf("test err HTTP %d: %s", respErr.Code, respErr.Body.String())
	}
	if strings.Contains(respErr.Body.String(), secret) {
		t.Fatalf("testProxyConnection leaked proxy password in error: %s", respErr.Body.String())
	}
}
