package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Pre-submission readiness check (I-8).
//
// This is ADVISORY and ADDITIVE. It never submits a finding anywhere and never
// mutates a finding's state. It gathers the signals a human needs to decide
// submit / revise / drop before sending a report to a bug-bounty program, and
// reports each as pass / warn / fail with a reason. Every input reuses the real
// pipeline code:
//
//   - scope match       → db.EvaluateAssetGate over the finding's assets, with
//                          the same global + task block/allow rules the finding
//                          scope gate (agent.checkFindingScopeGate) enforces.
//   - verification ≥ L3  → the finding's poe_level + verification_status (S1).
//   - dedup              → the finding's own duplicate disposition plus cross-task
//                          findings on shared assets (db.FindingsSharingAssets),
//                          compared by the real deterministic fingerprint
//                          (agent.FindingFingerprint) and vuln class.
//   - deny constraints   → the task's persisted deny constraints
//                          (ExplorationStore.ListConstraints, kind="deny"), which
//                          is where parseBountyBrief's DenyConstraints land,
//                          matched against the finding's class.
//
// The headline value is the recommendation: a single submit/revise/drop verdict
// derived from the checks, so a human can triage a queue of findings quickly
// without re-deriving scope, proof and program-rule eligibility by hand.

// ReadinessStatus is a per-check / overall verdict.
type ReadinessStatus string

const (
	ReadinessPass ReadinessStatus = "pass"
	ReadinessWarn ReadinessStatus = "warn"
	ReadinessFail ReadinessStatus = "fail"
)

// Readiness recommendations (advisory only; never an action).
const (
	ReadinessSubmit = "submit"
	ReadinessRevise = "revise"
	ReadinessDrop   = "drop"
)

// Check ids (stable keys for the UI).
const (
	ReadinessCheckScope        = "scope"
	ReadinessCheckVerification = "verification"
	ReadinessCheckDedup        = "dedup"
	ReadinessCheckDeny         = "deny_constraints"
	ReadinessCheckFPRisk       = "fp_risk"
)

const readinessDisclaimer = "Advisory only. This report never submits, discloses, or modifies the finding; a human decides submit/revise/drop."

// ReadinessCheck is one signal in the readiness report.
type ReadinessCheck struct {
	ID     string          `json:"id"`
	Label  string          `json:"label"`
	Status ReadinessStatus `json:"status"`
	Reason string          `json:"reason"`
	Detail string          `json:"detail,omitempty"`
}

// ReadinessReport is the full per-finding pre-submission readiness assessment.
type ReadinessReport struct {
	FindingID      int64            `json:"finding_id,string"`
	Name           string           `json:"name"`
	Severity       string           `json:"severity"`
	Overall        ReadinessStatus  `json:"overall"`
	Recommendation string           `json:"recommendation"`
	Checks         []ReadinessCheck `json:"checks"`
	GeneratedAt    time.Time        `json:"generated_at"`
	Disclaimer     string           `json:"disclaimer"`
}

// readinessDup is one cross-task duplicate candidate surfaced to the human.
type readinessDup struct {
	FindingID    int64
	TaskID       int64
	SameClass    bool
	SameFinger   bool
	VulnClass    string
	FindingTitle string
}

// readinessInput carries the already-resolved signals the pure evaluator needs.
// Keeping the evaluator free of DB access makes the submit/revise/drop logic
// unit-testable without a database.
type readinessInput struct {
	findingID          int64
	name               string
	severity           string
	vulnClass          string
	summary            string
	evidence           string
	status             string // triage status (findings.status)
	reportState        string // findings.report_state
	verificationStatus string
	poeLevel           int

	// scope
	scopeRulesPresent bool // any block or allow rule exists to evaluate against
	scopeAllowed      bool
	scopeReason       string // rejection reason when !scopeAllowed

	// dedup
	dupMarked        bool           // this finding is itself marked duplicate
	dups             []readinessDup // cross-task candidates on shared assets
	dedupUnavailable bool           // the duplicate query errored → cannot confirm uniqueness

	// deny constraints
	denyConstraints []string

	// fp advisory
	fpDowngrade bool
	fpScore     int
	fpReasons   []string
}

const readinessMinPOE = 3

// evaluateFindingReadiness is the pure core: it turns resolved signals into a
// report. It performs no I/O.
func evaluateFindingReadiness(in readinessInput) ReadinessReport {
	checks := []ReadinessCheck{
		evalScopeCheck(in),
		evalVerificationCheck(in),
		evalDedupCheck(in),
		evalDenyCheck(in),
	}
	// FP risk is an extra advisory signal (not one of the four mandated checks),
	// surfaced only when the deterministic guard flags something, so the human
	// sees the same heuristic that gates verification.
	if in.fpDowngrade || in.fpScore > 0 {
		checks = append(checks, evalFPRiskCheck(in))
	}

	overall := ReadinessPass
	for _, c := range checks {
		overall = worseReadiness(overall, c.Status)
	}

	return ReadinessReport{
		FindingID:      in.findingID,
		Name:           in.name,
		Severity:       in.severity,
		Overall:        overall,
		Recommendation: readinessRecommendation(checks),
		Checks:         checks,
		GeneratedAt:    time.Now().UTC(),
		Disclaimer:     readinessDisclaimer,
	}
}

func evalScopeCheck(in readinessInput) ReadinessCheck {
	c := ReadinessCheck{ID: ReadinessCheckScope, Label: "Scope match"}
	switch {
	case !in.scopeRulesPresent:
		c.Status = ReadinessWarn
		c.Reason = "no block/allow scope rules are configured, so the finding's scope could not be confirmed"
	case in.scopeAllowed:
		c.Status = ReadinessPass
		c.Reason = "finding targets an in-scope asset (passes the same gate the finding pipeline enforces)"
	default:
		c.Status = ReadinessFail
		c.Reason = "finding targets a blocked or out-of-scope asset"
		c.Detail = in.scopeReason
	}
	return c
}

func evalVerificationCheck(in readinessInput) ReadinessCheck {
	c := ReadinessCheck{ID: ReadinessCheckVerification, Label: "Verification level ≥ L3"}
	switch {
	case in.verificationStatus == db.VerificationFalsePositive:
		c.Status = ReadinessFail
		c.Reason = "finding is flagged as a false positive by verification"
	case in.poeLevel >= readinessMinPOE && in.verificationStatus == db.VerificationVerified:
		c.Status = ReadinessPass
		c.Reason = "proof-of-exploitation L" + strconv.Itoa(in.poeLevel) + " and verification status is verified"
	case in.poeLevel < readinessMinPOE:
		c.Status = ReadinessFail
		c.Reason = "proof-of-exploitation L" + strconv.Itoa(in.poeLevel) + " is below the required L3 (reproducible exploit)"
	default:
		// poe >= 3 but not verified (unverified / blocked / not_assessed)
		c.Status = ReadinessWarn
		c.Reason = "proof-of-exploitation L" + strconv.Itoa(in.poeLevel) + " but verification status is " + statusOrUnknown(in.verificationStatus)
	}
	return c
}

func evalDedupCheck(in readinessInput) ReadinessCheck {
	c := ReadinessCheck{ID: ReadinessCheckDedup, Label: "Duplicate check"}
	if in.dupMarked {
		c.Status = ReadinessFail
		c.Reason = "finding is already marked as a duplicate"
		return c
	}
	var exact, sameClass []readinessDup
	for _, d := range in.dups {
		if d.SameFinger {
			exact = append(exact, d)
		} else if d.SameClass {
			sameClass = append(sameClass, d)
		}
	}
	switch {
	case len(exact) == 0 && len(sameClass) == 0 && in.dedupUnavailable:
		// The overlap query errored: we cannot confirm this finding is unique, so
		// surface it for review rather than reporting a clean "no duplicates" pass.
		c.Status = ReadinessWarn
		c.Reason = "could not check for duplicate findings on this finding's assets; confirm uniqueness manually before submitting"
	case len(exact) > 0:
		c.Status = ReadinessFail
		c.Reason = "a finding with an identical fingerprint already exists in another task"
		c.Detail = describeDups(exact)
	case len(sameClass) > 0:
		c.Status = ReadinessWarn
		c.Reason = "other findings of the same class target a shared asset; confirm this is not a duplicate before submitting"
		c.Detail = describeDups(sameClass)
	default:
		c.Status = ReadinessPass
		c.Reason = "no overlapping findings found on this finding's assets"
	}
	return c
}

func evalDenyCheck(in readinessInput) ReadinessCheck {
	c := ReadinessCheck{ID: ReadinessCheckDeny, Label: "Program deny constraints"}
	if len(in.denyConstraints) == 0 {
		c.Status = ReadinessWarn
		c.Reason = "no program deny constraints are recorded for this task; eligibility against program rules could not be checked"
		return c
	}
	hits := matchDenyConstraints(in.name, in.vulnClass, in.summary, in.severity, in.poeLevel, in.denyConstraints)
	if len(hits) > 0 {
		c.Status = ReadinessFail
		c.Reason = "finding appears to match a program deny constraint (likely ineligible / not-applicable)"
		c.Detail = strings.Join(hits, "; ")
		return c
	}
	// No hit against the known vocabulary. If one or more recorded constraints
	// could not be mapped to any category, the matcher cannot vouch that they
	// don't apply — surface them for human review rather than passing silently.
	if n := countUninterpretableDenyConstraints(in.denyConstraints); n > 0 {
		c.Status = ReadinessWarn
		c.Reason = strconv.Itoa(n) + " program deny constraint(s) could not be automatically interpreted — review manually before submitting"
		return c
	}
	c.Status = ReadinessPass
	c.Reason = "finding does not match any recorded program deny constraint"
	return c
}

// countUninterpretableDenyConstraints returns how many non-empty recorded deny
// constraints mention none of the known deny categories' vocabulary, i.e. the
// deterministic matcher has no way to decide whether they apply to a finding.
func countUninterpretableDenyConstraints(constraints []string) int {
	cats := denyCategories()
	n := 0
	for _, raw := range constraints {
		lc := strings.ToLower(strings.TrimSpace(raw))
		if lc == "" {
			continue
		}
		mapped := false
		for _, cat := range cats {
			if constraintMentions(lc, cat.constraintHas) {
				mapped = true
				break
			}
		}
		if !mapped {
			n++
		}
	}
	return n
}

func evalFPRiskCheck(in readinessInput) ReadinessCheck {
	c := ReadinessCheck{ID: ReadinessCheckFPRisk, Label: "False-positive risk"}
	if in.fpDowngrade {
		c.Status = ReadinessWarn
		c.Reason = "the deterministic FP guard flagged this finding (risk score " + strconv.Itoa(in.fpScore) + ")"
	} else {
		c.Status = ReadinessWarn
		c.Reason = "the deterministic FP guard noted weaker signals (risk score " + strconv.Itoa(in.fpScore) + ", below the downgrade threshold)"
	}
	if len(in.fpReasons) > 0 {
		c.Detail = strings.Join(in.fpReasons, "; ")
	}
	return c
}

// readinessRecommendation derives the submit/revise/drop verdict. A finding is
// dropped when it is ineligible to submit at all (out of scope, program-denied,
// or an exact duplicate); revised when it could become submittable with more
// work (weak proof, a possible duplicate, or an unconfirmed scope); and
// submitted only when every check passes.
func readinessRecommendation(checks []ReadinessCheck) string {
	byID := make(map[string]ReadinessStatus, len(checks))
	worst := ReadinessPass
	for _, c := range checks {
		byID[c.ID] = c.Status
		worst = worseReadiness(worst, c.Status)
	}
	// Hard ineligibility → drop.
	if byID[ReadinessCheckScope] == ReadinessFail ||
		byID[ReadinessCheckDeny] == ReadinessFail ||
		byID[ReadinessCheckDedup] == ReadinessFail {
		return ReadinessDrop
	}
	// Fixable, or merely unconfirmed → revise.
	if worst != ReadinessPass {
		return ReadinessRevise
	}
	return ReadinessSubmit
}

func worseReadiness(a, b ReadinessStatus) ReadinessStatus {
	if readinessRank(b) > readinessRank(a) {
		return b
	}
	return a
}

func readinessRank(s ReadinessStatus) int {
	switch s {
	case ReadinessFail:
		return 2
	case ReadinessWarn:
		return 1
	default:
		return 0
	}
}

func statusOrUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "not assessed"
	}
	return s
}

func describeDups(dups []readinessDup) string {
	parts := make([]string, 0, len(dups))
	for _, d := range dups {
		label := "finding #" + strconv.FormatInt(d.FindingID, 10)
		if d.TaskID > 0 {
			label += " (task " + strconv.FormatInt(d.TaskID, 10) + ")"
		}
		if d.VulnClass != "" {
			label += " [" + d.VulnClass + "]"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, ", ")
}

// denyCategory maps a prohibited class to the needles that identify it inside a
// deny-constraint string and the predicate that decides whether a finding is an
// instance of that class. The needle vocabulary mirrors the policy-derived
// constraints parseBountyBrief emits, so a constraint produced by the parser is
// recognised here.
type denyCategory struct {
	label         string
	constraintHas []string
	findingMatch  func(kind, sev string, poe int) bool
}

var reDenyWord = regexp.MustCompile(`[a-z0-9]+`)

func denyCategories() []denyCategory {
	return []denyCategory{
		{
			label:         "missing security headers / cookie flags without demonstrated exploitability",
			constraintHas: []string{"security header", "missing header", "cookie flag"},
			findingMatch: func(kind, sev string, poe int) bool {
				return (containsAny(kind, "missing header", "security header", "x-frame-options",
					"x-content-type-options", "strict-transport-security", "content-security-policy",
					"cookie flag", "httponly", "samesite", "secure flag") &&
					!containsAny(kind, "bypass", "injection"))
			},
		},
		{
			label:         "rate-limiting / brute-force without bypassing a control",
			constraintHas: []string{"rate-limit", "rate limit", "brute force", "brute-force"},
			findingMatch: func(kind, sev string, poe int) bool {
				return containsAny(kind, "rate limit", "rate-limit", "brute force", "brute-force") &&
					!strings.Contains(kind, "bypass")
			},
		},
		{
			label:         "mail infrastructure configuration (SPF / DKIM / DMARC)",
			constraintHas: []string{"spf", "dkim", "dmarc", "mail infrastructure", "email spoof"},
			findingMatch: func(kind, sev string, poe int) bool {
				return containsAny(kind, "spf", "dkim", "dmarc", "dnssec", "email spoof", "mail spoof") &&
					!containsAny(kind, "takeover", "dangling")
			},
		},
		{
			label:         "denial-of-service / availability disruption",
			constraintHas: []string{"denial-of-service", "denial of service", "dos", "availability", "traffic flooding"},
			findingMatch: func(kind, sev string, poe int) bool {
				return containsAny(kind, "denial of service", "denial-of-service", "dos attack",
					" dos ", "traffic flood", "resource exhaustion")
			},
		},
		{
			label:         "social engineering / phishing",
			constraintHas: []string{"social engineering", "phishing"},
			findingMatch: func(kind, sev string, poe int) bool {
				return containsAny(kind, "social engineering", "phishing")
			},
		},
		{
			label:         "clickjacking on static pages without meaningful interaction",
			constraintHas: []string{"clickjacking"},
			findingMatch: func(kind, sev string, poe int) bool {
				return strings.Contains(kind, "clickjacking")
			},
		},
		{
			label:         "self-XSS (victim pastes into their own console)",
			constraintHas: []string{"self-xss", "self xss"},
			findingMatch: func(kind, sev string, poe int) bool {
				return containsAny(kind, "self-xss", "self xss")
			},
		},
		{
			label:         "automated scanner output without a working manual PoC",
			constraintHas: []string{"automated scanner", "scanner output"},
			findingMatch: func(kind, sev string, poe int) bool {
				// Only an eligibility concern when there is no L3 manual proof.
				return poe < readinessMinPOE
			},
		},
		{
			label:         "third-party service outside program ownership",
			constraintHas: []string{"third-party service", "third party service", "out of program ownership"},
			findingMatch: func(kind, sev string, poe int) bool {
				return containsAny(kind, "third-party", "third party", "3rd party")
			},
		},
	}
}

// matchDenyConstraints reports, for each recorded deny constraint, a human-readable
// reason when the finding looks like an instance of the prohibited class. It is
// deterministic and conservative: a constraint it does not recognise never
// produces a hit (so a novel program rule is surfaced to the human, not silently
// treated as satisfied — see the deny check's empty-vs-no-hit distinction).
func matchDenyConstraints(name, vulnClass, summary, severity string, poe int, constraints []string) []string {
	kind := " " + strings.ToLower(name+" "+vulnClass+" "+summary) + " "
	sev := strings.ToLower(strings.TrimSpace(severity))
	cats := denyCategories()
	var hits []string
	seen := make(map[string]struct{})
	for _, raw := range constraints {
		lc := strings.ToLower(raw)
		for _, cat := range cats {
			if !constraintMentions(lc, cat.constraintHas) {
				continue
			}
			if cat.findingMatch(kind, sev, poe) {
				if _, ok := seen[cat.label]; ok {
					continue
				}
				seen[cat.label] = struct{}{}
				hits = append(hits, cat.label)
			}
		}
	}
	return hits
}

func constraintMentions(constraint string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(constraint, n) {
			return true
		}
	}
	return false
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// --- HTTP handler + DB wiring -------------------------------------------------

var reReadinessURL = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)

// findingReadiness serves GET /api/exploration/findings/{id}/readiness.
func (s *Server) findingReadiness(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid finding id")
		return
	}
	report, err := s.buildReadinessReport(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if report == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, report)
}

// buildReadinessReport gathers the real pipeline signals for a finding and runs
// the pure evaluator. It performs no mutation and no submission.
func (s *Server) buildReadinessReport(id int64) (*ReadinessReport, error) {
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, nil
	}

	in := readinessInput{
		findingID:          f.ID,
		name:               f.Name,
		severity:           f.Severity,
		vulnClass:          f.VulnClass,
		summary:            f.Summary,
		evidence:           f.Evidence,
		status:             f.Status,
		reportState:        f.ReportState,
		verificationStatus: f.VerificationStatus,
		poeLevel:           f.PoELevel,
		dupMarked:          f.Status == db.FindingDuplicate || f.ReportState == "duplicate",
	}

	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}

	s.fillReadinessScope(&in, taskID, f)
	s.fillReadinessDedup(&in, taskID, f)
	s.fillReadinessDeny(&in, taskID)
	fillReadinessFP(&in, f)

	report := evaluateFindingReadiness(in)
	return &report, nil
}

// fillReadinessScope runs db.EvaluateAssetGate over the finding's assets using
// the same global + task block/allow rules the finding scope gate uses.
func (s *Server) fillReadinessScope(in *readinessInput, taskID int64, f *db.DBFinding) {
	as := s.m.pg.Assets()
	blockRules, err := as.ListAssetInterceptRules()
	if err != nil {
		in.scopeRulesPresent = true // rules may exist; we could not read them → fail closed
		in.scopeAllowed = false
		in.scopeReason = "scope rules could not be read: " + err.Error()
		return
	}
	var allowRules []db.AssetInterceptRule
	if taskID > 0 {
		tb, ta, terr := as.TaskInterceptRulesSplit(taskID)
		if terr != nil {
			in.scopeRulesPresent = true
			in.scopeAllowed = false
			in.scopeReason = "task scope rules could not be read: " + terr.Error()
			return
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	in.scopeRulesPresent = len(blockRules) > 0 || len(allowRules) > 0
	if !in.scopeRulesPresent {
		in.scopeAllowed = true
		return
	}

	// Prefer the finding's bound assets; fall back to URLs in its text, matching
	// the finding scope gate's fallback.
	if len(f.AssetIDs) > 0 {
		assets, aerr := as.GetByIDs(f.AssetIDs)
		if allowed, reason, resolved := evalAssetScope(assets, aerr, blockRules, allowRules); resolved {
			in.scopeAllowed = allowed
			in.scopeReason = reason
			return
		}
	}

	hosts, urls := readinessHostsFromText(f.Name + " " + f.Summary + " " + f.Evidence)
	if len(hosts) == 0 {
		// No assets and no hosts to evaluate: cannot confirm scope.
		in.scopeRulesPresent = false
		in.scopeAllowed = true
		return
	}
	if d := db.EvaluateAssetGate(blockRules, nil, hosts, nil, urls); !d.Allowed {
		in.scopeAllowed = false
		in.scopeReason = d.Reason
		return
	}
	if d := db.EvaluateAssetGate(nil, allowRules, hosts, nil, urls); !d.Allowed {
		in.scopeAllowed = false
		in.scopeReason = d.Reason
		return
	}
	in.scopeAllowed = true
}

// evalAssetScope applies the block/allow gate to a finding's bound assets.
//
// resolved reports whether the assets yielded a definitive scope decision. It is
// true when the gate ran (allowed set accordingly) AND, critically, when the
// assets could not be read at all (aerr != nil): a finding bound to assets whose
// records cannot be loaded must fail closed, not fall through to the weaker
// text/host fallback which could report in-scope. resolved is false only when
// there was no error but also no assets to evaluate, leaving the caller free to
// try the text fallback.
func evalAssetScope(assets []*db.Asset, aerr error, blockRules, allowRules []db.AssetInterceptRule) (allowed bool, reason string, resolved bool) {
	if aerr != nil {
		return false, "finding assets could not be read: " + aerr.Error(), true
	}
	if len(assets) == 0 {
		return false, "", false
	}
	for _, a := range assets {
		domains, ips, urls := a.InterceptCandidates()
		if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			return false, d.Reason, true
		}
	}
	return true, "", true
}

func readinessHostsFromText(text string) (hosts, urls []string) {
	for _, raw := range reReadinessURL.FindAllString(text, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;)"))
		if err != nil || u.Hostname() == "" {
			continue
		}
		hosts = append(hosts, strings.ToLower(u.Hostname()))
		urls = append(urls, u.String())
	}
	return hosts, urls
}

// fillReadinessDedup finds cross-task findings on the same assets and compares
// them to the target by deterministic fingerprint and vuln class.
func (s *Server) fillReadinessDedup(in *readinessInput, taskID int64, f *db.DBFinding) {
	if len(f.AssetIDs) == 0 {
		return
	}
	store := s.m.pg.Exploration(0) // expID unused by FindingsSharingAssets
	nodes, err := store.FindingsSharingAssets(f.AssetIDs, taskID, 50)
	if err != nil {
		// Cannot confirm uniqueness → mark unavailable so the check warns rather
		// than silently passing as "no duplicates".
		in.dedupUnavailable = true
		return
	}
	if len(nodes) == 0 {
		return
	}
	targetFP := agent.FindingFingerprint(db.RecordFindingInput{
		VulnClass: f.VulnClass,
		Name:      f.Name,
		Summary:   f.Summary,
		Evidence:  f.Evidence,
		AssetIDs:  f.AssetIDs,
	})
	targetClass := normalizeReadinessClass(f.VulnClass)
	for _, n := range nodes {
		if n == nil || n.FindingID == 0 || n.FindingID == f.ID {
			continue
		}
		other, gerr := s.m.pg.GetFinding(n.FindingID)
		if gerr != nil || other == nil {
			continue
		}
		dup := readinessDup{
			FindingID:    other.ID,
			TaskID:       n.SourceTaskID,
			VulnClass:    other.VulnClass,
			FindingTitle: other.Name,
		}
		if targetClass != "" && normalizeReadinessClass(other.VulnClass) == targetClass {
			dup.SameClass = true
		}
		if targetFP != "" {
			otherFP := agent.FindingFingerprint(db.RecordFindingInput{
				VulnClass: other.VulnClass,
				Name:      other.Name,
				Summary:   other.Summary,
				Evidence:  other.Evidence,
				AssetIDs:  other.AssetIDs,
			})
			if otherFP != "" && otherFP == targetFP {
				dup.SameFinger = true
			}
		}
		if dup.SameClass || dup.SameFinger {
			in.dups = append(in.dups, dup)
		}
	}
}

func normalizeReadinessClass(s string) string {
	return strings.Join(reDenyWord.FindAllString(strings.ToLower(s), -1), "_")
}

// fillReadinessDeny loads the task's persisted deny constraints.
func (s *Server) fillReadinessDeny(in *readinessInput, taskID int64) {
	if taskID <= 0 {
		return
	}
	t := s.m.ResolveTask(strconv.FormatInt(taskID, 10))
	if t == nil || t.Store == nil {
		return
	}
	cons, err := t.Store.ListConstraints()
	if err != nil {
		return
	}
	for _, c := range cons {
		if c.Kind == "deny" && strings.TrimSpace(c.Text) != "" {
			in.denyConstraints = append(in.denyConstraints, c.Text)
		}
	}
}

// fillReadinessFP runs the deterministic FP guard on the finding metadata, the
// same guard the verification pipeline uses.
func fillReadinessFP(in *readinessInput, f *db.DBFinding) {
	res := agent.AssessFalsePositiveRisk(agent.FPGateInput{
		Name:      f.Name,
		VulnClass: f.VulnClass,
		Severity:  f.Severity,
		Summary:   f.Summary,
		Evidence:  f.Evidence,
		POELevel:  f.PoELevel,
	})
	in.fpDowngrade = res.Downgrade
	in.fpScore = res.RiskScore
	in.fpReasons = res.Reasons
}
