package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type ParsedBountyAsset struct {
	Value string `json:"value"`
	Kind  string `json:"kind"` // domain | wildcard | url | mobile | ip | cidr
	Note  string `json:"note,omitempty"`
}

type ParsedBountyCredential struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note,omitempty"`
}

type ParsedBounty struct {
	ProgramName      string                   `json:"program_name"`
	Platform         string                   `json:"platform"`
	ProgramURL       string                   `json:"program_url,omitempty"`
	BountyRange      string                   `json:"bounty_range,omitempty"`
	Description      string                   `json:"description"`
	Goal             string                   `json:"goal"`
	InScope          []ParsedBountyAsset      `json:"in_scope"`
	OutOfScope       []ParsedBountyAsset      `json:"out_of_scope"`
	DenyConstraints  []string                 `json:"deny_constraints"`
	AllowConstraints []string                 `json:"allow_constraints"`
	Credentials      []ParsedBountyCredential `json:"credentials"`
	AIUsed           bool                     `json:"ai_used"`
	AIWarning        string                   `json:"ai_warning,omitempty"`
	DetectedFormat   string                   `json:"detected_format"`
}

const maxBountyParseBytes = 256 * 1024

var (
	reBountyURL      = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)
	reBountyWildcard = regexp.MustCompile(`(?i)\*\.(?:[a-z0-9-]+\.)+[a-z]{2,}`)
	reBountyDomain   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|app|dev|chat|cloud|ai|co|uk|de|fr|nl|eu|me|tv|gg|xyz|tech|info|biz|us|ca|au|jp)\b`)
	reBountyMobileID = regexp.MustCompile(`\b(?:com|org|net|io|app)\.[a-z0-9_]+(?:\.[a-z0-9_]+){1,4}\b`)
	reBountyCIDR     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	reBountyMoney    = regexp.MustCompile(`\$[0-9][0-9,]*(?:\s*[–\-—to]+\s*\$[0-9][0-9,]*)?`)
	reBountyPhone    = regexp.MustCompile(`\+\d[\d\s\-]{7,16}\d`)
	reBountyOTP      = regexp.MustCompile(`(?i)\bOTP[:\s]*([0-9]{4,8})\b`)
)

var platformBoilerplateHosts = map[string]bool{
	"hackerone.com":      true,
	"docs.hackerone.com": true,
	"api.hackerone.com":  true,
	"bugcrowd.com":       true,
	"docs.bugcrowd.com":  true,
	"intigriti.com":      true,
	"app.intigriti.com":  true,
	"yeswehack.com":      true,
	"owasp.org":          true,
	"cwe.mitre.org":      true,
	"cve.mitre.org":      true,
	"w3.org":             true,
	"schema.org":         true,
	"example.com":        true,
}

func (s *Server) parseBountyBrief(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RawText string `json:"raw_text"`
		Format  string `json:"format"` // auto | text | h1_csv | burp_json
		UseAI   *bool  `json:"use_ai"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBountyParseBytes+8192)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	raw := strings.TrimSpace(req.RawText)
	if raw == "" {
		writeErr(w, 400, "raw_text is required")
		return
	}
	if len(raw) > maxBountyParseBytes {
		raw = raw[:maxBountyParseBytes]
	}

	out := parseBountyDeterministic(raw, strings.TrimSpace(req.Format))

	wantAI := req.UseAI == nil || *req.UseAI
	if wantAI {
		prov, _, ok := s.globalProvider()
		if !ok || prov == nil {
			out.AIWarning = "No global LLM configured; used deterministic parser."
		} else {
			if aiRes, err := parseBountyWithLLM(r.Context(), prov, raw, out); err != nil {
				out.AIWarning = fmt.Sprintf("AI extraction fallback (%v); used deterministic parser.", err)
			} else {
				out = mergeBountyResults(out, aiRes)
				out.AIUsed = true
			}
		}
	}
	writeJSON(w, 200, out)
}

func detectBountyFormat(raw, hint string) string {
	switch strings.ToLower(hint) {
	case "h1_csv", "burp_json", "text":
		return strings.ToLower(hint)
	}
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"target"`) && strings.Contains(trimmed, `"scope"`) {
		return "burp_json"
	}
	firstLine := strings.ToLower(strings.SplitN(trimmed, "\n", 2)[0])
	if strings.Contains(firstLine, "identifier") && strings.Contains(firstLine, "asset_type") {
		return "h1_csv"
	}
	return "text"
}

func parseBountyDeterministic(raw, formatHint string) ParsedBounty {
	fmtKind := detectBountyFormat(raw, formatHint)
	out := ParsedBounty{
		Platform:         detectBountyPlatform(raw),
		ProgramURL:       detectProgramURL(raw),
		DetectedFormat:   fmtKind,
		InScope:          []ParsedBountyAsset{},
		OutOfScope:       []ParsedBountyAsset{},
		DenyConstraints:  []string{},
		AllowConstraints: []string{},
		Credentials:      []ParsedBountyCredential{},
	}

	switch fmtKind {
	case "burp_json":
		parseBurpScopeJSON(raw, &out)
	case "h1_csv":
		parseHackerOneCSV(raw, &out)
	default:
		parseBountyFreeText(raw, &out)
	}

	if out.ProgramName == "" {
		if len(out.InScope) > 0 {
			out.ProgramName = out.InScope[0].Value + " Bug Bounty"
		} else {
			out.ProgramName = out.Platform + " Bug Bounty"
		}
	}
	if out.Description == "" {
		out.Description = fmt.Sprintf("[Bug Bounty · %s] %s", out.Platform, out.ProgramName)
	}
	if out.Goal == "" {
		out.Goal = buildDefaultBountyGoal(&out)
	}
	return out
}

func detectBountyPlatform(raw string) string {
	low := strings.ToLower(raw)
	switch {
	case strings.Contains(low, "hackerone.com") || (strings.Contains(low, "signal requirement") && strings.Contains(low, "bounty")):
		return "HackerOne"
	case strings.Contains(low, "bugcrowd.com") || strings.Contains(low, "vrt"):
		return "Bugcrowd"
	case strings.Contains(low, "intigriti.com"):
		return "Intigriti"
	case strings.Contains(low, "yeswehack.com"):
		return "YesWeHack"
	default:
		return "VDP / Private"
	}
}

func detectProgramURL(raw string) string {
	for _, u := range reBountyURL.FindAllString(raw, -1) {
		u = strings.TrimRight(u, ".,;)")
		low := strings.ToLower(u)
		if (strings.Contains(low, "hackerone.com/") && !strings.Contains(low, "docs.hackerone.com") && !strings.Contains(low, "/bounty_table_versions") && !strings.Contains(low, "/policy_versions")) ||
			strings.Contains(low, "bugcrowd.com/") ||
			strings.Contains(low, "intigriti.com/") ||
			strings.Contains(low, "yeswehack.com/") {
			return u
		}
	}
	return ""
}

func parseBurpScopeJSON(raw string, out *ParsedBounty) {
	var doc struct {
		Target struct {
			Scope struct {
				Include []struct {
					Enabled bool   `json:"enabled"`
					Host    string `json:"host"`
					File    string `json:"file"`
				} `json:"include"`
				Exclude []struct {
					Enabled bool   `json:"enabled"`
					Host    string `json:"host"`
					File    string `json:"file"`
				} `json:"exclude"`
			} `json:"scope"`
		} `json:"target"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		parseBountyFreeText(raw, out)
		return
	}
	seenIn := map[string]bool{}
	seenOut := map[string]bool{}
	for _, inc := range doc.Target.Scope.Include {
		if !inc.Enabled && len(doc.Target.Scope.Include) > 0 {
			continue
		}
		val, kind := unescapeBurpHost(inc.Host)
		if val != "" && !seenIn[val] {
			seenIn[val] = true
			out.InScope = append(out.InScope, ParsedBountyAsset{Value: val, Kind: kind})
		}
	}
	for _, exc := range doc.Target.Scope.Exclude {
		val, kind := unescapeBurpHost(exc.Host)
		if val != "" && !seenOut[val] {
			seenOut[val] = true
			out.OutOfScope = append(out.OutOfScope, ParsedBountyAsset{Value: val, Kind: kind})
		}
	}
	out.Platform = "VDP / Private"
	if len(out.InScope) > 0 {
		out.ProgramName = strings.TrimPrefix(out.InScope[0].Value, "*.") + " (Burp Scope)"
	}
}

func unescapeBurpHost(hostRegex string) (string, string) {
	s := strings.TrimSpace(hostRegex)
	s = strings.TrimPrefix(s, "^")
	s = strings.TrimSuffix(s, "$")
	s = strings.ReplaceAll(s, `\.`, ".")
	if strings.HasPrefix(s, ".*.") {
		s = "*." + strings.TrimPrefix(s, ".*.")
		return s, "wildcard"
	}
	if strings.HasPrefix(s, "*.") {
		return s, "wildcard"
	}
	if strings.ContainsAny(s, "[]()|+?") {
		return "", ""
	}
	if net.ParseIP(s) != nil {
		return s, "ip"
	}
	if strings.Contains(s, ".") {
		return strings.ToLower(s), "domain"
	}
	return "", ""
}

func parseHackerOneCSV(raw string, out *ParsedBounty) {
	out.Platform = "HackerOne"
	r := csv.NewReader(strings.NewReader(raw))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		parseBountyFreeText(raw, out)
		return
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, key string) string {
		if idx, ok := col[key]; ok && idx < len(row) {
			return strings.TrimSpace(row[idx])
		}
		return ""
	}
	seenIn := map[string]bool{}
	seenOut := map[string]bool{}
	for _, row := range rows[1:] {
		ident := get(row, "identifier")
		if ident == "" {
			continue
		}
		assetType := strings.ToUpper(get(row, "asset_type"))
		eligible := strings.ToLower(get(row, "eligible_for_submission"))
		note := get(row, "instruction")
		if note == "" {
			note = get(row, "max_severity")
		}
		kind := classifyAssetKind(ident, assetType)
		asset := ParsedBountyAsset{Value: ident, Kind: kind, Note: note}
		if eligible == "false" || eligible == "0" || eligible == "no" {
			if !seenOut[ident] {
				seenOut[ident] = true
				out.OutOfScope = append(out.OutOfScope, asset)
			}
		} else {
			if !seenIn[ident] {
				seenIn[ident] = true
				out.InScope = append(out.InScope, asset)
			}
		}
	}
	if len(out.InScope) > 0 {
		out.ProgramName = strings.TrimPrefix(out.InScope[0].Value, "*.") + " (HackerOne CSV)"
	}
}

func classifyAssetKind(val, hint string) string {
	low := strings.ToLower(strings.TrimSpace(val))
	h := strings.ToUpper(hint)
	switch {
	case strings.Contains(h, "ANDROID") || strings.Contains(h, "IOS") || strings.Contains(h, "MOBILE") || reBountyMobileID.MatchString(low) && !strings.HasPrefix(low, "http"):
		return "mobile"
	case strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://"):
		return "url"
	case strings.HasPrefix(low, "*."):
		return "wildcard"
	case reBountyCIDR.MatchString(low):
		return "cidr"
	case net.ParseIP(low) != nil:
		return "ip"
	default:
		return "domain"
	}
}

func parseBountyFreeText(raw string, out *ParsedBounty) {
	lines := strings.Split(raw, "\n")
	inOutSection := false
	seenIn := map[string]bool{}
	seenOut := map[string]bool{}
	addIn := func(val, kind string) {
		v := strings.TrimSpace(strings.TrimRight(val, ".,;)"))
		if v == "" || isPlatformBoilerplate(v) || seenIn[strings.ToLower(v)] {
			return
		}
		seenIn[strings.ToLower(v)] = true
		out.InScope = append(out.InScope, ParsedBountyAsset{Value: v, Kind: kind})
	}
	addOut := func(val, kind string) {
		v := strings.TrimSpace(strings.TrimRight(val, ".,;)"))
		if v == "" || isPlatformBoilerplate(v) || seenOut[strings.ToLower(v)] {
			return
		}
		seenOut[strings.ToLower(v)] = true
		out.OutOfScope = append(out.OutOfScope, ParsedBountyAsset{Value: v, Kind: kind})
	}

	// Extract money range if present.
	if matches := reBountyMoney.FindAllString(raw, -1); len(matches) > 0 {
		out.BountyRange = matches[0]
	}

	// Program name heuristic.
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		if strings.Contains(low, "vulnerability disclosure program") || strings.Contains(low, "bug bounty program") {
			name := strings.TrimSpace(strings.Split(t, "Vulnerability Disclosure")[0])
			name = strings.TrimSpace(strings.Split(name, "Bug Bounty")[0])
			name = strings.TrimRight(name, " -–|:")
			if name != "" && len(name) <= 80 {
				out.ProgramName = name
				break
			}
		}
	}
	if out.ProgramName == "" && out.ProgramURL != "" {
		if u, err := url.Parse(out.ProgramURL); err == nil {
			seg := strings.Trim(u.Path, "/")
			if parts := strings.Split(seg, "/"); len(parts) > 0 && parts[0] != "" {
				out.ProgramName = strings.ToUpper(parts[0][:1]) + parts[0][1:]
			}
		}
	}

	for _, line := range lines {
		t := strings.TrimSpace(line)
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "out of scope") || strings.HasPrefix(low, "out-of-scope") ||
			strings.HasPrefix(low, "scope exclusions") || strings.HasPrefix(low, "excluded") ||
			strings.HasPrefix(low, "non-qualifying") {
			inOutSection = true
		} else if strings.HasPrefix(low, "in scope") || strings.HasPrefix(low, "in-scope") ||
			strings.HasPrefix(low, "high-interest assets") || strings.HasPrefix(low, "high interest assets") ||
			strings.HasPrefix(low, "overview") {
			inOutSection = false
		}

		// Extract wildcards, CIDRs, mobile IDs, domains.
		for _, w := range reBountyWildcard.FindAllString(t, -1) {
			if inOutSection {
				addOut(strings.ToLower(w), "wildcard")
			} else {
				addIn(strings.ToLower(w), "wildcard")
			}
		}
		for _, c := range reBountyCIDR.FindAllString(t, -1) {
			if inOutSection {
				addOut(c, "cidr")
			} else {
				addIn(c, "cidr")
			}
		}
		for _, m := range reBountyMobileID.FindAllString(t, -1) {
			if inOutSection {
				addOut(m, "mobile")
			} else {
				addIn(m, "mobile")
			}
		}
		for _, d := range reBountyDomain.FindAllString(t, -1) {
			ld := strings.ToLower(d)
			if seenIn["*."+ld] || seenOut["*."+ld] || reBountyMobileID.MatchString(ld) {
				continue
			}
			if inOutSection {
				addOut(ld, "domain")
			} else {
				addIn(ld, "domain")
			}
		}

		// Credential extraction (e.g., "Member: +1 880 999 0001" with OTP context).
		if strings.Contains(low, "staging") || strings.Contains(low, "credential") || strings.Contains(low, "otp") ||
			strings.Contains(low, "member:") || strings.Contains(low, "owner:") || strings.Contains(low, "test account") {
			if phones := reBountyPhone.FindAllString(t, -1); len(phones) > 0 {
				otp := ""
				if m := reBountyOTP.FindStringSubmatch(raw); len(m) == 2 {
					otp = m[1]
				}
				dom := "staging"
				if len(out.InScope) > 0 {
					dom = strings.TrimPrefix(out.InScope[0].Value, "*.")
				}
				note := "Extracted from program brief"
				if idx := strings.Index(t, ":"); idx > 0 && idx < 24 {
					note = strings.TrimSpace(t[:idx])
				}
				out.Credentials = append(out.Credentials, ParsedBountyCredential{
					Domain:   dom,
					Username: strings.TrimSpace(phones[0]),
					Password: otp,
					Note:     note,
				})
			}
		}
	}

	// Policy-derived deny constraints.
	lowAll := strings.ToLower(raw)
	policyChecks := []struct {
		needle string
		rule   string
	}{
		{"denial-of-service", "Do NOT perform denial-of-service (DoS), traffic flooding, or availability disruption"},
		{"social engineering", "Do NOT perform social engineering or phishing attacks"},
		{"automated scanner", "Do NOT submit automated scanner output without a working manual PoC"},
		{"missing security header", "Do NOT report missing security headers or cookie flags without demonstrated exploitability"},
		{"rate-limiting", "Do NOT report generic rate-limiting or brute-force without bypassing an existing control"},
		{"third-party service", "Do NOT target third-party services or external applications out of program ownership"},
		{"spf", "Do NOT report mail infrastructure configuration issues (SPF, DKIM, DMARC)"},
		{"clickjacking on static", "Do NOT report clickjacking on static pages without meaningful user interaction"},
	}
	for _, pc := range policyChecks {
		if strings.Contains(lowAll, pc.needle) {
			out.DenyConstraints = append(out.DenyConstraints, pc.rule)
		}
	}
}

func isPlatformBoilerplate(val string) bool {
	low := strings.ToLower(strings.TrimPrefix(val, "*."))
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		if u, err := url.Parse(low); err == nil {
			low = strings.ToLower(u.Hostname())
		}
	}
	if platformBoilerplateHosts[low] {
		return true
	}
	for host := range platformBoilerplateHosts {
		if strings.HasSuffix(low, "."+host) {
			return true
		}
	}
	return false
}

func buildDefaultBountyGoal(out *ParsedBounty) string {
	targets := make([]string, 0, 5)
	for i, a := range out.InScope {
		if i >= 5 {
			break
		}
		targets = append(targets, a.Value)
	}
	targetStr := "in-scope program assets"
	if len(targets) > 0 {
		targetStr = strings.Join(targets, ", ")
	}
	return fmt.Sprintf(
		"Identify high-impact and critical security vulnerabilities (account takeover, broken access control/IDOR, auth bypass, SSRF, injection, sensitive data exposure) across %s for the %s %s program. Provide reproducible PoCs for every finding and strictly respect all scope exclusions.",
		targetStr, out.ProgramName, out.Platform,
	)
}

func parseBountyWithLLM(ctx context.Context, prov llm.Provider, raw string, base ParsedBounty) (ParsedBounty, error) {
	clipped := raw
	if len(clipped) > 24000 {
		clipped = clipped[:24000]
	}
	prompt := "Extract a structured Bug Bounty task specification from the raw program text below.\n" +
		"Return ONLY valid JSON (no markdown fences) with this exact shape:\n" +
		`{"program_name":"...","platform":"HackerOne|Bugcrowd|Intigriti|YesWeHack|VDP / Private","program_url":"...","bounty_range":"...","description":"short 1-line summary","goal":"focused high-impact testing goal mentioning key targets and rules","in_scope":[{"value":"...","kind":"domain|wildcard|url|mobile|ip|cidr","note":"..."}],"out_of_scope":[{"value":"...","kind":"domain|wildcard|url|mobile|ip|cidr","note":"..."}],"deny_constraints":["..."],"allow_constraints":["..."],"credentials":[{"domain":"...","username":"...","password":"...","note":"..."}]}` + "\n\n" +
		"Rules:\n" +
		"- NEVER include hackerone.com, bugcrowd.com, intigriti.com, yeswehack.com, or doc links in in_scope.\n" +
		"- Put explicitly excluded hosts, prod-vs-staging exclusions, or third-party hosts in out_of_scope.\n" +
		"- Convert prohibited testing & ineligible finding types into crisp deny_constraints.\n" +
		"- Extract any provided test/staging accounts or OTPs into credentials.\n\n" +
		"RAW INPUT:\n" + clipped

	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	msg, _, _, err := prov.Complete(cctx, llm.CompletionRequest{
		System:    []string{"You are an expert Bug Bounty program triage assistant. Output strictly valid JSON only."},
		Messages:  []llm.Message{llm.UserText(prompt)},
		MaxTokens: 2048,
	})
	if err != nil {
		return ParsedBounty{}, err
	}
	jsonText := extractBountyJSONObject(msg.Text())
	var parsed ParsedBounty
	if err := json.Unmarshal([]byte(jsonText), &parsed); err != nil {
		return ParsedBounty{}, fmt.Errorf("json parse: %w", err)
	}
	parsed.DetectedFormat = base.DetectedFormat
	return parsed, nil
}

func extractBountyJSONObject(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = s[nl+1:]
		}
		if end := strings.LastIndex(s, "```"); end >= 0 {
			s = s[:end]
		}
		s = strings.TrimSpace(s)
	}
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}

func mergeBountyResults(det, ai ParsedBounty) ParsedBounty {
	out := det
	if s := strings.TrimSpace(ai.ProgramName); s != "" {
		out.ProgramName = s
	}
	if s := strings.TrimSpace(ai.Platform); s != "" {
		out.Platform = s
	}
	if s := strings.TrimSpace(ai.ProgramURL); s != "" {
		out.ProgramURL = s
	}
	if s := strings.TrimSpace(ai.BountyRange); s != "" {
		out.BountyRange = s
	}
	if s := strings.TrimSpace(ai.Description); s != "" {
		out.Description = s
	}
	if s := strings.TrimSpace(ai.Goal); s != "" {
		out.Goal = s
	}
	// Merge assets while filtering boilerplate and preserving deterministic CSV/Burp entries.
	if len(ai.InScope) > 0 {
		seen := map[string]bool{}
		merged := make([]ParsedBountyAsset, 0, len(ai.InScope)+len(det.InScope))
		for _, a := range ai.InScope {
			v := strings.TrimSpace(a.Value)
			if v == "" || isPlatformBoilerplate(v) || seen[strings.ToLower(v)] {
				continue
			}
			seen[strings.ToLower(v)] = true
			if a.Kind == "" {
				a.Kind = classifyAssetKind(v, "")
			}
			a.Value = v
			merged = append(merged, a)
		}
		if det.DetectedFormat != "text" {
			for _, a := range det.InScope {
				if !seen[strings.ToLower(a.Value)] {
					seen[strings.ToLower(a.Value)] = true
					merged = append(merged, a)
				}
			}
		}
		if len(merged) > 0 {
			out.InScope = merged
		}
	}
	if len(ai.OutOfScope) > 0 {
		seen := map[string]bool{}
		var merged []ParsedBountyAsset
		for _, a := range ai.OutOfScope {
			v := strings.TrimSpace(a.Value)
			if v == "" || isPlatformBoilerplate(v) || seen[strings.ToLower(v)] {
				continue
			}
			seen[strings.ToLower(v)] = true
			if a.Kind == "" {
				a.Kind = classifyAssetKind(v, "")
			}
			a.Value = v
			merged = append(merged, a)
		}
		out.OutOfScope = merged
	}
	if len(ai.DenyConstraints) > 0 {
		out.DenyConstraints = dedupStrings(ai.DenyConstraints)
	}
	if len(ai.AllowConstraints) > 0 {
		out.AllowConstraints = dedupStrings(ai.AllowConstraints)
	}
	if len(ai.Credentials) > 0 {
		out.Credentials = ai.Credentials
	}
	return out
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		out = append(out, t)
	}
	return out
}
