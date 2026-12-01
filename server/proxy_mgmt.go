package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/traffic"
	"golang.org/x/net/proxy"
)

type storedProxyProfile struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	Notes     string `json:"notes,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

type proxyProfileDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Scheme    string `json:"scheme"`
	HostHint  string `json:"host_hint"`
	HasAuth   bool   `json:"has_auth"`
	Notes     string `json:"notes,omitempty"`
	Active    bool   `json:"active"`
	CreatedAt int64  `json:"created_at"`
}

func normalizeProxyInput(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(raw), "socks5h://") {
		raw = "socks5://" + raw[len("socks5h://"):]
	}
	return raw
}

func newProxyProfileID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "px-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("px-%d", time.Now().UnixNano())
}

func (s *Server) loadProxyProfiles() ([]storedProxyProfile, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	raw, ok, err := s.m.pg.GetSetting(settingProxyProfiles)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return nil, err
	}
	var out []storedProxyProfile
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) saveProxyProfiles(list []storedProxyProfile) error {
	if s.m == nil || s.m.pg == nil {
		return fmt.Errorf("database unavailable")
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingProxyProfiles, string(b))
}

func (s *Server) proxyProfilesPayload() map[string]any {
	stored, _ := s.loadProxyProfiles()
	savedGlobal := s.m.GlobalProxySaved()
	dtos := make([]proxyProfileDTO, 0, len(stored))
	for _, p := range stored {
		u, err := url.Parse(p.URL)
		scheme, hasAuth := "", false
		if err == nil {
			scheme = u.Scheme
			hasAuth = u.User != nil && (u.User.Username() != "" || func() bool { _, ok := u.User.Password(); return ok }())
		}
		dtos = append(dtos, proxyProfileDTO{
			ID:        p.ID,
			Name:      p.Name,
			Scheme:    scheme,
			HostHint:  proxyWithoutCredentials(p.URL),
			HasAuth:   hasAuth,
			Notes:     p.Notes,
			Active:    savedGlobal != "" && p.URL == savedGlobal,
			CreatedAt: p.CreatedAt,
		})
	}
	sort.SliceStable(dtos, func(i, j int) bool {
		if dtos[i].Active != dtos[j].Active {
			return dtos[i].Active
		}
		return dtos[i].CreatedAt > dtos[j].CreatedAt
	})
	_, _, _, _, _, wsProxy := s.m.WebSearch()
	return map[string]any{
		"profiles":             dtos,
		"active_hint":          s.m.GlobalProxyHint(),
		"enabled":              s.m.GlobalProxyEnabled(),
		"proxy_set":            savedGlobal != "",
		"traffic_capture":      s.m.TrafficEnabled(),
		"web_search_proxy_set": strings.TrimSpace(wsProxy) != "",
	}
}

func (s *Server) rebuildAgentsIfLLMConfigured() {
	s.cfgMu.Lock()
	on := s.llmOn
	cfg := s.llmCfg
	s.cfgMu.Unlock()
	if on {
		_ = s.applyLLM(cfg)
	}
}

func (s *Server) listProxyProfiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.proxyProfilesPayload())
}

func (s *Server) saveProxyProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		URL           string `json:"url"`
		Notes         string `json:"notes"`
		Activate      bool   `json:"activate"`
		SyncWebSearch bool   `json:"sync_web_search"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	req.Name = strings.TrimSpace(req.Name)
	req.Notes = strings.TrimSpace(req.Notes)
	req.URL = normalizeProxyInput(req.URL)
	if req.Name == "" {
		writeErr(w, 400, "profile name is required")
		return
	}
	list, err := s.loadProxyProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var targetURL string
	updated := false
	if req.ID != "" {
		for i := range list {
			if list[i].ID == req.ID {
				list[i].Name = req.Name
				list[i].Notes = req.Notes
				if req.URL != "" && !isMaskedSecret(req.URL) {
					if _, err := traffic.ValidateProxyURL(req.URL); err != nil {
						writeErr(w, 400, scrubProxyCredentials(err.Error(), req.URL))
						return
					}
					list[i].URL = req.URL
				}
				targetURL = list[i].URL
				updated = true
				break
			}
		}
		if !updated {
			writeErr(w, 404, "proxy profile not found")
			return
		}
	} else {
		if req.URL == "" || isMaskedSecret(req.URL) {
			writeErr(w, 400, "proxy url is required")
			return
		}
		if _, err := traffic.ValidateProxyURL(req.URL); err != nil {
			writeErr(w, 400, scrubProxyCredentials(err.Error(), req.URL))
			return
		}
		targetURL = req.URL
		list = append(list, storedProxyProfile{
			ID:        newProxyProfileID(),
			Name:      req.Name,
			URL:       targetURL,
			Notes:     req.Notes,
			CreatedAt: time.Now().Unix(),
		})
	}
	if err := s.saveProxyProfiles(list); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.Activate {
		if err := s.applyActivatedProxy(targetURL, req.SyncWebSearch); err != nil {
			writeErr(w, 400, scrubProxyCredentials(err.Error(), targetURL))
			return
		}
	}
	writeJSON(w, 200, s.proxyProfilesPayload())
}

func (s *Server) deleteProxyProfile(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "missing profile id")
		return
	}
	list, err := s.loadProxyProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	filtered := make([]storedProxyProfile, 0, len(list))
	found := false
	for _, p := range list {
		if p.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, p)
	}
	if !found {
		writeErr(w, 404, "proxy profile not found")
		return
	}
	if err := s.saveProxyProfiles(filtered); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.proxyProfilesPayload())
}

func (s *Server) activateProxyProfile(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "missing profile id")
		return
	}
	var req struct {
		SyncWebSearch bool `json:"sync_web_search"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	list, err := s.loadProxyProfiles()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var found *storedProxyProfile
	for i := range list {
		if list[i].ID == id {
			found = &list[i]
			break
		}
	}
	if found == nil {
		writeErr(w, 404, "proxy profile not found")
		return
	}
	if err := s.applyActivatedProxy(found.URL, req.SyncWebSearch); err != nil {
		writeErr(w, 400, scrubProxyCredentials(err.Error(), found.URL))
		return
	}
	writeJSON(w, 200, s.proxyProfilesPayload())
}

func (s *Server) applyActivatedProxy(rawURL string, syncWebSearch bool) error {
	if err := s.m.SetGlobalProxy(rawURL); err != nil {
		return err
	}
	if syncWebSearch {
		on, backend, _, _, _, _ := s.m.WebSearch()
		p := rawURL
		if err := s.m.SetWebSearch(on, backend, nil, nil, nil, &p); err != nil {
			return err
		}
	}
	s.rebuildAgentsIfLLMConfigured()
	return nil
}

// proxyTestEndpoint is overridable in tests so unit tests never touch public internet.
var proxyTestEndpoint = "https://api.ipify.org?format=json"

func (s *Server) testProxyConnection(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy     string `json:"proxy"`
		ProfileID string `json:"profile_id"`
		Mode      string `json:"mode"` // active | direct
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	targetProxy := ""
	explicit := normalizeProxyInput(req.Proxy)
	if explicit != "" && !isMaskedSecret(explicit) {
		targetProxy = explicit
	} else if pid := strings.TrimSpace(req.ProfileID); pid != "" {
		list, err := s.loadProxyProfiles()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		for _, p := range list {
			if p.ID == pid {
				targetProxy = p.URL
				break
			}
		}
		if targetProxy == "" {
			writeErr(w, 404, "proxy profile not found")
			return
		}
	} else if strings.ToLower(strings.TrimSpace(req.Mode)) != "direct" {
		targetProxy = s.m.GlobalProxy()
	}

	var parsed *url.URL
	if targetProxy != "" {
		var err error
		parsed, err = traffic.ValidateProxyURL(targetProxy)
		if err != nil {
			writeJSON(w, 200, map[string]any{
				"ok":        false,
				"via_proxy": false,
				"host_hint": "",
				"error":     scrubProxyCredentials(err.Error(), targetProxy),
			})
			return
		}
	}

	ip, lat, err := probeExitIP(r.Context(), parsed, proxyTestEndpoint)
	hint := ""
	if parsed != nil {
		hint = proxyWithoutCredentials(parsed.String())
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"ok":         false,
			"via_proxy":  parsed != nil,
			"host_hint":  hint,
			"latency_ms": lat.Milliseconds(),
			"error":      scrubProxyCredentials(err.Error(), targetProxy),
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"ip":         ip,
		"via_proxy":  parsed != nil,
		"host_hint":  hint,
		"latency_ms": lat.Milliseconds(),
	})
}

func probeExitIP(ctx context.Context, proxyURL *url.URL, endpoint string) (string, time.Duration, error) {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 8 * time.Second,
		}).DialContext,
	}
	if proxyURL != nil {
		switch proxyURL.Scheme {
		case "socks5":
			var auth *proxy.Auth
			if proxyURL.User != nil {
				pw, _ := proxyURL.User.Password()
				auth = &proxy.Auth{User: proxyURL.User.Username(), Password: pw}
			}
			dialer, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, &net.Dialer{Timeout: 8 * time.Second})
			if err != nil {
				return "", 0, err
			}
			tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
				if cd, ok := dialer.(proxy.ContextDialer); ok {
					return cd.DialContext(dctx, network, addr)
				}
				return dialer.Dial(network, addr)
			}
		default:
			tr.Proxy = http.ProxyURL(proxyURL)
		}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   12 * time.Second,
	}
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "Goliath-Proxy-Check/1.0")
	start := time.Now()
	resp, err := client.Do(req)
	lat := time.Since(start)
	if err != nil {
		return "", lat, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", lat, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", lat, fmt.Errorf("exit ip check returned HTTP %d", resp.StatusCode)
	}
	var obj struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(body, &obj); err == nil && strings.TrimSpace(obj.IP) != "" {
		return strings.TrimSpace(obj.IP), lat, nil
	}
	plain := strings.TrimSpace(string(body))
	if plain == "" {
		return "", lat, fmt.Errorf("empty exit ip response")
	}
	return plain, lat, nil
}

func scrubProxyCredentials(msg, rawURL string) string {
	if rawURL == "" {
		return msg
	}
	msg = strings.ReplaceAll(msg, rawURL, proxyWithoutCredentials(rawURL))
	if u, err := url.Parse(rawURL); err == nil && u.User != nil {
		if user := u.User.Username(); user != "" {
			msg = strings.ReplaceAll(msg, user, "***")
		}
		if pass, ok := u.User.Password(); ok && pass != "" {
			msg = strings.ReplaceAll(msg, pass, "***")
		}
	}
	return msg
}
