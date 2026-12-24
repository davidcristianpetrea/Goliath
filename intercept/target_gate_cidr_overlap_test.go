package intercept

import (
	"net/netip"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func cidrTarget(cidr string) *checkedTarget {
	ct := &checkedTarget{}
	ct.Kind = TargetCIDR
	ct.Host = netip.MustParsePrefix(cidr).Masked().String()
	return ct
}

// M-8: a CIDR target that merely CONTAINS a blocked address, or whose span
// OVERLAPS a blocked CIDR, must be blocked — not only when the range text or its
// network address matches a rule literally.
func TestBlockRuleCIDROverlap(t *testing.T) {
	cases := []struct {
		name   string
		target string
		rule   db.AssetInterceptRule
		want   bool
	}{
		{"exact_ip inside range", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "exact_ip", Pattern: "192.0.2.50"}, true},
		{"exact_ip outside range", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "exact_ip", Pattern: "198.51.100.1"}, false},
		{"exact_ip at network address", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "exact_ip", Pattern: "192.0.2.0"}, true},
		{"blocked CIDR is subnet (upper half, not network addr)", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "cidr", Pattern: "192.0.2.128/25"}, true},
		{"blocked CIDR is supernet", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "cidr", Pattern: "192.0.0.0/16"}, true},
		{"blocked CIDR equal", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "cidr", Pattern: "192.0.2.0/24"}, true},
		{"blocked CIDR disjoint", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "cidr", Pattern: "198.51.100.0/24"}, false},
		{"disabled rule ignored", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: false, Kind: "exact_ip", Pattern: "192.0.2.50"}, false},
		{"different family never overlaps", "192.0.2.0/24",
			db.AssetInterceptRule{Enabled: true, Kind: "cidr", Pattern: "2001:db8::/32"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, hit := blockRule([]db.AssetInterceptRule{c.rule}, cidrTarget(c.target))
			if hit != c.want {
				t.Fatalf("target %s vs rule %+v: hit=%v want=%v", c.target, c.rule, hit, c.want)
			}
		})
	}
}

func TestPrefixesOverlap(t *testing.T) {
	ov := func(a, b string) bool {
		return prefixesOverlap(netip.MustParsePrefix(a), netip.MustParsePrefix(b))
	}
	if !ov("192.0.2.0/24", "192.0.2.128/25") {
		t.Fatal("subnet should overlap its supernet")
	}
	if !ov("192.0.2.128/25", "192.0.2.0/24") {
		t.Fatal("supernet should overlap its subnet (order-independent)")
	}
	if ov("192.0.2.0/25", "192.0.2.128/25") {
		t.Fatal("disjoint halves must not overlap")
	}
	if ov("192.0.2.0/24", "2001:db8::/48") {
		t.Fatal("IPv4 and IPv6 never overlap")
	}
}
