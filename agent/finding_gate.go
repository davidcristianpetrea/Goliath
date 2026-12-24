package agent

import (
	"github.com/Autumn-27/artex/db"
)

// findingScopeStore is the subset of *db.AssetStore the scope gate reads. It is an
// interface only so the fail-closed error paths can be unit-tested without a live
// datastore; *db.AssetStore satisfies it in production.
type findingScopeStore interface {
	ListAssetInterceptRules() ([]db.AssetInterceptRule, error)
	TaskInterceptRulesSplit(taskID int64) (block, allow []db.AssetInterceptRule, err error)
	GetByIDs(ids []int64) ([]*db.Asset, error)
}

// checkFindingScopeGate enforces global + task-level asset intercept/allow rules
// on report_finding so findings against blocked or out-of-scope hosts are rejected
// before entering the findings table. Returns empty string when allowed.
func (t *ToolSet) checkFindingScopeGate(input db.RecordFindingInput) string {
	if t == nil || t.as == nil || t.taskID <= 0 {
		return ""
	}
	return evalFindingScopeGate(t.as, t.taskID, input)
}

// evalFindingScopeGate holds the gate logic, parameterised over the store so the
// fail-closed branches are testable.
func evalFindingScopeGate(as findingScopeStore, taskID int64, input db.RecordFindingInput) string {
	// Fail closed: a rule-load error must not evaluate as an empty rule set
	// (= allow all) and silently drop the task's allow-list. Mirrors insertAssets
	// and CheckAssetsIntercept, which refuse on the same two reads. A rejected
	// report_finding is recoverable (the agent re-calls once the datastore
	// recovers); a silent out-of-scope submission is the mission's hardest penalty.
	blockRules, err := as.ListAssetInterceptRules()
	if err != nil {
		return "scope gate unavailable: could not read global interception rules; not registering to avoid an out-of-scope submission"
	}
	tb, ta, err := as.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return "scope gate unavailable: could not read task interception/allow rules; not registering to avoid an out-of-scope submission"
	}
	blockRules = append(blockRules, tb...)
	allowRules := ta
	if len(blockRules) == 0 && len(allowRules) == 0 {
		return ""
	}

	// Always derive candidates from the finding's explicit http(s) URLs in
	// Name+Summary+Evidence. The shared extractor classifies an IP-literal host as
	// an IP so IP/CIDR rules see it (M-7); a plain host goes to the domain bucket.
	textDomains, textIPs, textURLs := db.CandidatesFromText(input.Name + " " + input.Summary + " " + input.Evidence)

	// BLOCK pass on the text URLs runs regardless of agent-supplied AssetIDs (L-2):
	// an in-scope or non-existent id must not let a blocked host named in the text
	// slip through. Block rules are absolute; allowRules is passed nil so only the
	// block stage can fire. (A valid finding that merely references a blocked host
	// is intentionally dropped: a lost finding is far cheaper than an out-of-scope
	// submission.)
	if len(textDomains) > 0 || len(textIPs) > 0 {
		if d := db.EvaluateAssetGate(blockRules, nil, textDomains, textIPs, textURLs); !d.Allowed {
			return "finding targets blocked/out-of-scope host: " + d.Reason
		}
	}

	// Bound-asset resolution is fail-closed, mirroring the rule-load reads above: a
	// GetByIDs error must not silently fall through to the URL-text fallback (which
	// allows a finding with no http(s) URL even while block/allow rules exist). A
	// transient datastore error thus rejects — recoverable on re-call — rather than
	// letting a possibly out-of-scope finding register.
	if len(input.AssetIDs) > 0 {
		assets, err := as.GetByIDs(input.AssetIDs)
		if err != nil {
			return "scope gate unavailable: could not resolve finding assets; not registering to avoid an out-of-scope submission"
		}
		for _, a := range assets {
			// Shared extractor: includes bound domains and classifies the URL host
			// as IP vs domain, so IP/CIDR rules and bound domains are both honored.
			domains, ips, urls := a.InterceptCandidates()
			if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
				return "finding targets blocked/out-of-scope asset: " + d.Reason
			}
		}
		return ""
	}

	// Fallback when no AssetIDs were passed: the text URLs also decide the allow
	// pass. Nothing to evaluate → allow (no http(s) URL to gate on).
	if len(textDomains) == 0 && len(textIPs) == 0 {
		return ""
	}
	// ALLOW pass: no host was blocked; require at least one mentioned host to be
	// in the allow scope (disjunctive). Inert when no allow rules are configured,
	// so a finding mentioning an external redirect/SSRF target alongside an
	// in-scope host is still accepted (the original anti-false-rejection intent).
	if d := db.EvaluateAssetGate(nil, allowRules, textDomains, textIPs, textURLs); !d.Allowed {
		return "finding targets blocked/out-of-scope host: " + d.Reason
	}
	return ""
}
