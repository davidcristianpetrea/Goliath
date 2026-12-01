package agent

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var reFindingURL = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)

// checkFindingScopeGate enforces global + task-level asset intercept/allow rules
// on report_finding so findings against blocked or out-of-scope hosts are rejected
// before entering the findings table. Returns empty string when allowed.
func (t *ToolSet) checkFindingScopeGate(input db.RecordFindingInput) string {
	if t == nil || t.as == nil || t.taskID <= 0 {
		return ""
	}
	blockRules, err := t.as.ListAssetInterceptRules()
	if err != nil {
		return ""
	}
	var allowRules []db.AssetInterceptRule
	if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	if len(blockRules) == 0 && len(allowRules) == 0 {
		return ""
	}

	if len(input.AssetIDs) > 0 {
		if assets, err := t.as.GetByIDs(input.AssetIDs); err == nil && len(assets) > 0 {
			for _, a := range assets {
				domains, ips, urls := assetInterceptCandidatesFromAsset(a)
				if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
					return "finding targets blocked/out-of-scope asset: " + d.Reason
				}
			}
			return ""
		}
	}

	// Fallback when no AssetIDs were passed: check explicit http(s) URLs in Name+Summary.
	// Allow if at least one extracted host is in-scope (prevents false rejections on
	// findings that mention an external redirect target alongside an in-scope host).
	matches := reFindingURL.FindAllString(input.Name+" "+input.Summary, -1)
	var rejectReason string
	checked := 0
	for _, raw := range matches {
		u, err := url.Parse(strings.TrimRight(raw, ".,;)"))
		if err != nil || u.Hostname() == "" {
			continue
		}
		checked++
		host := strings.ToLower(u.Hostname())
		d := db.EvaluateAssetGate(blockRules, allowRules, []string{host}, nil, []string{u.String()})
		if d.Allowed {
			return ""
		}
		if rejectReason == "" {
			rejectReason = d.Reason
		}
	}
	if checked > 0 && rejectReason != "" {
		return "finding targets blocked/out-of-scope host: " + rejectReason
	}
	return ""
}

func assetInterceptCandidatesFromAsset(a *db.Asset) (domains, ips, urls []string) {
	if a == nil {
		return nil, nil, nil
	}
	if a.Domain != "" {
		domains = append(domains, a.Domain)
	}
	if a.RootDomain != "" {
		domains = append(domains, a.RootDomain)
	}
	if a.IP != "" {
		ips = append(ips, a.IP)
	}
	if a.URL != "" {
		urls = append(urls, a.URL)
		if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" {
			domains = append(domains, u.Hostname())
		}
	}
	return domains, ips, urls
}
