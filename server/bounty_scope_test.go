package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// asRule converts a derived task rule input into the AssetInterceptRule form the
// gate matches with, so a test can run the real matcher over derived rules.
func asRule(in db.TaskInterceptRuleInput) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: in.Enabled, Kind: in.Kind, Pattern: in.Pattern, Note: in.Note, Action: in.Action}
}

func asRules(in []db.TaskInterceptRuleInput) []db.AssetInterceptRule {
	out := make([]db.AssetInterceptRule, 0, len(in))
	for _, r := range in {
		out = append(out, asRule(r))
	}
	return out
}

func hasRule(rules []db.TaskInterceptRuleInput, action, kind, pattern string) bool {
	for _, r := range rules {
		if r.Action == action && r.Kind == kind && r.Pattern == pattern {
			return true
		}
	}
	return false
}

// Piece 1: an out-of-scope URL asset yields a host block rule, not a fragile URL
// rule, and that host rule blocks the evasion variants a URL rule would miss.
func TestBountyBlockRules_URLBecomesHostRule(t *testing.T) {
	got := bountyBlockRules(ParsedBountyAsset{Value: "https://admin.example.com/login", Kind: "url"})

	if !hasRule(got, "block", "exact_domain", "admin.example.com") {
		t.Fatalf("expected an exact_domain block rule for the host; got %+v", got)
	}
	if !hasRule(got, "block", "fuzzy_domain", ".admin.example.com") {
		t.Fatalf("expected a fuzzy_domain subdomain block rule for the host; got %+v", got)
	}
	// It must NOT fall back to a string-fragile URL rule.
	for _, r := range got {
		if r.Kind == "exact_url" || r.Kind == "fuzzy_url" {
			t.Fatalf("derived a fragile URL rule %+v; a host rule was expected instead", r)
		}
	}

	// Prove the gap. All of these URL spellings reach the same host, so a block
	// must catch every one. A fuzzy_url rule (what the review UI emitted for a
	// URL asset) misses a dot-segment or a percent-encoded path; an exact_url
	// rule additionally misses a trailing slash or an added query. The derived
	// host rule hits the host name the gate resolves, regardless of the URL.
	fuzzy := []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "https://admin.example.com/login"}}
	exact := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_url", Pattern: "https://admin.example.com/login"}}

	fuzzyMisses := []string{
		"https://admin.example.com/./login", // dot-segment splits the substring
		"https://admin.example.com/%2e/login",
	}
	exactMisses := []string{
		"https://admin.example.com/login/",    // trailing slash
		"https://admin.example.com/login?x=1", // added query
		"https://ADMIN.example.com/login",     // different case
	}
	for _, u := range fuzzyMisses {
		if _, _, hit := db.MatchAssetInterceptRules(fuzzy, nil, nil, []string{u}); hit {
			t.Fatalf("fuzzy_url unexpectedly matched %q", u)
		}
	}
	for _, u := range exactMisses {
		if _, _, hit := db.MatchAssetInterceptRules(exact, nil, nil, []string{u}); hit {
			t.Fatalf("exact_url unexpectedly matched %q", u)
		}
	}
	// The gate resolves every variant to the host admin.example.com and matches
	// block rules on that domain candidate; the derived host rule blocks it.
	for _, u := range append(append([]string{}, fuzzyMisses...), exactMisses...) {
		if _, _, hit := db.MatchAssetInterceptRules(asRules(got), []string{"admin.example.com"}, nil, nil); !hit {
			t.Fatalf("derived host rule did not block the host reached by %q", u)
		}
	}
}

func TestBountyBlockRules_Kinds(t *testing.T) {
	cases := []struct {
		name        string
		asset       ParsedBountyAsset
		wantAction  string
		wantKind    string
		wantPattern string
	}{
		{"wildcard", ParsedBountyAsset{Value: "*.staging.example.com", Kind: "wildcard"}, "block", "fuzzy_domain", ".staging.example.com"},
		{"cidr", ParsedBountyAsset{Value: "10.0.0.0/8", Kind: "cidr"}, "block", "cidr", "10.0.0.0/8"},
		{"ip", ParsedBountyAsset{Value: "203.0.113.5", Kind: "ip"}, "block", "exact_ip", "203.0.113.5"},
		{"bare domain", ParsedBountyAsset{Value: "Blocked.Example.com", Kind: "domain"}, "block", "exact_domain", "blocked.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := bountyBlockRules(c.asset)
			if !hasRule(got, c.wantAction, c.wantKind, c.wantPattern) {
				t.Fatalf("want %s/%s/%q in %+v", c.wantAction, c.wantKind, c.wantPattern, got)
			}
		})
	}
}

// IPv6 bracket forms must normalise to a canonical exact_ip rule.
func TestBountyBlockRules_IPv6(t *testing.T) {
	got := bountyBlockRules(ParsedBountyAsset{Value: "https://[2001:db8::1]:8443/x", Kind: "url"})
	if !hasRule(got, "block", "exact_ip", "2001:db8::1") {
		t.Fatalf("expected exact_ip 2001:db8::1 for a bracketed IPv6 URL; got %+v", got)
	}
	got2 := bountyBlockRules(ParsedBountyAsset{Value: "[2001:db8::2]", Kind: "ip"})
	if !hasRule(got2, "block", "exact_ip", "2001:db8::2") {
		t.Fatalf("expected exact_ip 2001:db8::2 for a bracketed IPv6 literal; got %+v", got2)
	}
}

// Piece 2: concrete in-scope hosts/IPs become exact (host, port) exemptions on
// the standard web ports; wildcards and CIDRs are left to raise approval.
func TestBountyInScopeExemptions_ConcreteOnly(t *testing.T) {
	assets := []ParsedBountyAsset{
		{Value: "api.example.com", Kind: "domain"},
		{Value: "198.51.100.7", Kind: "ip"},
		{Value: "*.example.com", Kind: "wildcard"}, // must be skipped
		{Value: "10.0.0.0/8", Kind: "cidr"},        // must be skipped
		{Value: "com.example.app", Kind: "mobile"}, // must be skipped
	}
	ex := bountyInScopeExemptions(assets)

	want := map[string]bool{
		db.TargetKey("api.example.com", 80):  true,
		db.TargetKey("api.example.com", 443): true,
		db.TargetKey("198.51.100.7", 80):     true,
		db.TargetKey("198.51.100.7", 443):    true,
	}
	got := map[string]bool{}
	for _, e := range ex {
		got[db.TargetKey(e.Host, e.Port)] = true
	}
	for k := range want {
		if !got[k] {
			t.Fatalf("missing in-scope exemption %s; got %+v", k, ex)
		}
	}
	// Nothing derived from a wildcard, CIDR or mobile id.
	for _, e := range ex {
		if e.Host == "example.com" || e.Host == "com.example.app" || e.Host == "10.0.0.0/8" {
			t.Fatalf("exemption %+v was derived from a non-concrete asset; it must be left to approval", e)
		}
	}
}

// An explicit in-scope port is honoured in addition to the standard web ports.
func TestBountyInScopeExemptions_ExplicitPort(t *testing.T) {
	ex := bountyInScopeExemptions([]ParsedBountyAsset{{Value: "https://api.example.com:8443/", Kind: "url"}})
	keys := map[string]bool{}
	for _, e := range ex {
		keys[db.TargetKey(e.Host, e.Port)] = true
	}
	for _, p := range []int{80, 443, 8443} {
		if !keys[db.TargetKey("api.example.com", p)] {
			t.Fatalf("expected api.example.com:%d exemption; got %+v", p, ex)
		}
	}
}

func TestMergeExemptions_PreservesCurrent(t *testing.T) {
	current := []db.TargetExemption{{Host: "kept.example.com", Port: 443, Note: "operator"}}
	add := []db.TargetExemption{
		{Host: "kept.example.com", Port: 443, Note: "dup — must not duplicate"},
		{Host: "new.example.com", Port: 80, Note: "seed"},
	}
	out := mergeExemptions(current, add)
	if len(out) != 2 {
		t.Fatalf("want 2 merged entries, got %d: %+v", len(out), out)
	}
	if out[0].Host != "kept.example.com" || out[0].Note != "operator" {
		t.Fatalf("current entry not preserved verbatim: %+v", out[0])
	}
}

func TestBountyTaskScope(t *testing.T) {
	cases := []struct {
		asset     ParsedBountyAsset
		kind, val string
	}{
		{ParsedBountyAsset{Value: "*.example.com", Kind: "wildcard"}, "root_domain", "example.com"},
		{ParsedBountyAsset{Value: "example.com", Kind: "domain"}, "root_domain", "example.com"},
		{ParsedBountyAsset{Value: "api.dev.example.com", Kind: "domain"}, "subdomain", "api.dev.example.com"},
		{ParsedBountyAsset{Value: "10.0.0.0/8", Kind: "cidr"}, "cidr", "10.0.0.0/8"},
		{ParsedBountyAsset{Value: "https://shop.example.com/cart", Kind: "url"}, "subdomain", "shop.example.com"},
	}
	for _, c := range cases {
		kind, val, _, ok := bountyTaskScope(c.asset)
		if !ok || kind != c.kind || val != c.val {
			t.Fatalf("bountyTaskScope(%q) = (%q,%q,ok=%v), want (%q,%q)", c.asset.Value, kind, val, ok, c.kind, c.val)
		}
	}
}
