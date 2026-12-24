package db

import (
	"reflect"
	"sort"
	"testing"
)

// L-1: fuzzy_domain is a proper domain-suffix match at a label boundary, not a
// raw substring, so a rule for ".example.com" no longer accepts a longer name
// that merely contains the text.
func TestFuzzyDomainLabelBoundary(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		domain  string
		want    bool
	}{
		{"apex matches", ".example.com", "example.com", true},
		{"apex matches without leading dot pattern", "example.com", "example.com", true},
		{"subdomain matches", ".example.com", "api.example.com", true},
		{"deep subdomain matches", ".example.com", "a.b.example.com", true},
		// "example.com" appears as a substring but not as a proper suffix: rejected.
		{"sibling label rejected", ".example.com", "example.com.example.org", false},
		{"label-boundary-but-not-suffix rejected", ".example.com", "api.example.com.example.org", false},
		{"prefix-only pattern rejected", "blocked.example", "blocked.example.com", false},
		{"case-insensitive", ".Example.COM", "API.example.com", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, ok := MatchAssetInterceptRules(
				[]AssetInterceptRule{rule("fuzzy_domain", c.pattern, true)},
				[]string{c.domain}, nil, nil)
			if ok != c.want {
				t.Fatalf("fuzzy_domain pattern %q vs %q: hit=%v want=%v", c.pattern, c.domain, ok, c.want)
			}
		})
	}
}

// M-7: CandidatesFromText classifies an IP-literal URL host as an IP (so IP/CIDR
// rules see it) and any other host as a domain, mirroring InterceptCandidates.
func TestCandidatesFromText(t *testing.T) {
	text := "see https://192.0.2.9/admin and http://api.example.com/x plus junk 203.0.113.0 (not a url)"
	domains, ips, urls := CandidatesFromText(text)
	sort.Strings(domains)
	sort.Strings(ips)
	if !reflect.DeepEqual(domains, []string{"api.example.com"}) {
		t.Fatalf("domains = %v, want [api.example.com]", domains)
	}
	if !reflect.DeepEqual(ips, []string{"192.0.2.9"}) {
		t.Fatalf("ips = %v, want [192.0.2.9]", ips)
	}
	if len(urls) != 2 {
		t.Fatalf("urls = %v, want 2", urls)
	}

	// The IP host must reach IP/CIDR block rules, which the old domain-only
	// classification prevented.
	if _, _, ok := MatchAssetInterceptRules(
		[]AssetInterceptRule{rule("cidr", "192.0.2.0/24", true)}, domains, ips, urls); !ok {
		t.Fatal("an IP in a finding URL must be matchable by a CIDR rule")
	}
	if _, _, ok := MatchAssetInterceptRules(
		[]AssetInterceptRule{rule("exact_ip", "192.0.2.9", true)}, domains, ips, urls); !ok {
		t.Fatal("an IP in a finding URL must be matchable by an exact_ip rule")
	}
}
