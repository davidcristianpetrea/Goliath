package server

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// bountyPreSeedPorts are the ports an in-scope host is pre-exempted on so that
// a brief-created, gated task reaches its own in-scope assets without a per-host
// human approval (the F2 "approval storm"). The target-gate exemption list keys
// on (host, port) exactly (intercept/target_gate.go, db.TargetKey), so a bounty
// web host is seeded on the two ports that carry almost all bounty HTTP traffic.
// A dial to any other port still raises an approval — the conservative default.
var bountyPreSeedPorts = []int{80, 443}

// bountyBlockRules derives the task-level block rules for one out-of-scope
// bounty asset, preferring host / CIDR / IP rules over the string-fragile URL
// rules (exact_url / fuzzy_url).
//
// The network target gate matches URL rules once, on the URL as the call writes
// it, so exact_url/fuzzy_url are slipped past by a different case, %2F, a
// trailing slash, an added query, /./, or a URL the tool builds at run time
// (intercept/target_gate.go:170-175, db/asset_intercept_match.go:49-53). A
// domain / IP / CIDR rule is matched on the resolved target name and address, so
// it cannot be evaded that way. When an out-of-scope asset is or contains a
// host, this returns an exact_domain rule for the host plus a fuzzy_domain
// ".host" rule for its subdomains, in place of a URL rule.
//
// Broadening note: deriving a host rule from a path-scoped URL
// (https://host/only-this-path) blocks the whole host, not one path. That is the
// correct conservative reading of "out of scope" for a security gate, and the
// operator reviews the parsed scope before launch; the original value is kept in
// the rule note so a path-scoped exclusion is visible and can be narrowed.
func bountyBlockRules(a ParsedBountyAsset) []db.TaskInterceptRuleInput {
	val := strings.TrimSpace(a.Value)
	if val == "" {
		return nil
	}
	note := strings.TrimSpace(a.Note)
	if note == "" {
		note = "Out of scope"
	}
	rule := func(kind, pattern string) db.TaskInterceptRuleInput {
		return db.TaskInterceptRuleInput{Enabled: true, Action: "block", Kind: kind, Pattern: pattern, Note: note}
	}

	// A wildcard asset (*.example.com) is a subdomain pattern: block it and the
	// apex's subdomains with a fuzzy_domain ".apex" rule.
	if a.Kind == "wildcard" || strings.HasPrefix(val, "*.") {
		apex := strings.ToLower(strings.TrimPrefix(val, "*."))
		if apex == "" {
			return nil
		}
		return []db.TaskInterceptRuleInput{rule("fuzzy_domain", "."+apex)}
	}

	// Everything else is normalised through the same parser the gate uses, so a
	// URL, a host, a host:port, a [IPv6] literal or a CIDR all resolve to a
	// canonical host/kind. An entry the parser rejects falls back to an
	// exact_domain rule on the lower-cased value rather than being dropped.
	t, ok := intercept.NormalizeTarget(val)
	if !ok {
		return []db.TaskInterceptRuleInput{rule("exact_domain", strings.ToLower(val))}
	}
	switch t.Kind {
	case intercept.TargetIP:
		return []db.TaskInterceptRuleInput{rule("exact_ip", t.Host)}
	case intercept.TargetCIDR:
		return []db.TaskInterceptRuleInput{rule("cidr", t.Host)}
	default: // TargetDomain
		return []db.TaskInterceptRuleInput{
			rule("exact_domain", t.Host),
			rule("fuzzy_domain", "."+t.Host),
		}
	}
}

// bountyAllowRules derives the task-level allow rules for one in-scope bounty
// asset. Allow rules play no role in the network target gate (only block rules,
// pins and exemptions do); they matter at the finding gate
// (agent/finding_gate.go), where an in-scope allow rule keeps a legitimate
// finding from being dropped. They mirror what the review UI emitted before this
// mapping moved server-side, so finding-time behaviour is unchanged.
func bountyAllowRules(a ParsedBountyAsset) []db.TaskInterceptRuleInput {
	val := strings.TrimSpace(a.Value)
	if val == "" || a.Kind == "mobile" {
		return nil
	}
	note := strings.TrimSpace(a.Note)
	if note == "" {
		note = "In scope"
	}
	rule := func(kind, pattern string) db.TaskInterceptRuleInput {
		return db.TaskInterceptRuleInput{Enabled: true, Action: "allow", Kind: kind, Pattern: pattern, Note: note}
	}
	if a.Kind == "wildcard" || strings.HasPrefix(val, "*.") {
		apex := strings.ToLower(strings.TrimPrefix(val, "*."))
		if apex == "" {
			return nil
		}
		return []db.TaskInterceptRuleInput{
			rule("fuzzy_domain", "."+apex),
			rule("exact_domain", apex),
		}
	}
	t, ok := intercept.NormalizeTarget(val)
	if !ok {
		return []db.TaskInterceptRuleInput{rule("exact_domain", strings.ToLower(val))}
	}
	switch t.Kind {
	case intercept.TargetIP:
		return []db.TaskInterceptRuleInput{rule("exact_ip", t.Host)}
	case intercept.TargetCIDR:
		return []db.TaskInterceptRuleInput{rule("cidr", t.Host)}
	default:
		return []db.TaskInterceptRuleInput{rule("exact_domain", t.Host)}
	}
}

// bountyInScopeExemptions derives the exact (host, port) target-gate exemption
// entries that pre-seed a brief-created, gated task's in-scope hosts so they are
// reachable without a per-host approval.
//
// Only a *concrete* host or IP is pre-seeded. A wildcard (*.example.com) covers
// unbounded subdomains and a CIDR covers a range; neither can be expressed as an
// exact exemption entry (db SetExemptions rejects wildcards and CIDRs), so they
// are deliberately left to raise an approval — the correct conservative
// behaviour. A host that resolves to a private / loopback / metadata address has
// its exemption voided at check time (intercept exemptionHolds / voidsExemption),
// so pre-seeding can never open a path to internal infrastructure.
//
// The returned list is passed to Interceptor.SetExemptions, which normalises,
// validates and drops anything unsafe; this function only proposes candidates.
func bountyInScopeExemptions(assets []ParsedBountyAsset) []db.TargetExemption {
	var out []db.TargetExemption
	seen := map[string]bool{}
	add := func(host string, port int, note string) {
		key := db.TargetKey(host, port)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, db.TargetExemption{Host: host, Port: port, Note: note})
	}
	for _, a := range assets {
		val := strings.TrimSpace(a.Value)
		if val == "" {
			continue
		}
		// Wildcards, CIDRs and mobile app IDs cannot be a concrete exempt host.
		if a.Kind == "wildcard" || a.Kind == "cidr" || a.Kind == "mobile" || strings.HasPrefix(val, "*.") {
			continue
		}
		t, ok := intercept.NormalizeTarget(val)
		if !ok || t.Kind == intercept.TargetCIDR {
			continue
		}
		note := strings.TrimSpace(a.Note)
		if note == "" {
			note = "In-scope bounty host (auto pre-seed)"
		}
		ports := append([]int(nil), bountyPreSeedPorts...)
		if t.Port != 0 {
			ports = append(ports, t.Port) // honour an explicit in-scope port too
		}
		for _, p := range ports {
			add(t.Host, p, note)
		}
	}
	return out
}

// bountyTaskScope maps one in-scope bounty asset to a task_scope row (the task's
// range boundary read by the agent/tool layer, not by the network gate). It
// mirrors the mapping the review UI performed before it moved server-side.
func bountyTaskScope(a ParsedBountyAsset) (kind, value, reason string, ok bool) {
	val := strings.TrimSpace(a.Value)
	if val == "" {
		return "", "", "", false
	}
	reason = strings.TrimSpace(a.Note)
	if reason == "" {
		reason = "In-scope bounty asset"
	}
	switch {
	case a.Kind == "wildcard" || strings.HasPrefix(val, "*."):
		return "root_domain", strings.TrimPrefix(val, "*."), reason, true
	case a.Kind == "ip" || a.Kind == "cidr":
		return a.Kind, val, reason, true
	case a.Kind == "mobile":
		return "keyword", val, reason, true
	}
	host := val
	if strings.Contains(val, "://") {
		t, ok := intercept.NormalizeTarget(val)
		if !ok {
			return "", "", "", false
		}
		host = t.Host
	}
	if labels := strings.Count(host, ".") + 1; labels <= 2 {
		return "root_domain", host, reason, true
	}
	return "subdomain", host, reason, true
}

// mergeExemptions returns the union of the current exemption list and the
// proposed pre-seed entries, keyed on (host, port), with current entries kept as
// they are. The caller passes the result to SetExemptions (which replaces the
// whole list), so the merge preserves every operator-set exemption.
func mergeExemptions(current, add []db.TargetExemption) []db.TargetExemption {
	out := append([]db.TargetExemption(nil), current...)
	seen := map[string]bool{}
	for _, e := range current {
		seen[db.TargetKey(e.Host, e.Port)] = true
	}
	for _, e := range add {
		key := db.TargetKey(e.Host, e.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}

// bountyScopeSummary is a short, human-readable account of what a brief→task
// mapping produced, for the create response and the server log.
func bountyScopeSummary(blocks, allows int, exempt []db.TargetExemption, gate bool) string {
	return fmt.Sprintf("gate=%v, block_rules=%d, allow_rules=%d, in_scope_exemptions=%d",
		gate, blocks, allows, len(exempt))
}
