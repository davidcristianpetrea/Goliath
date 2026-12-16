package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// These tests exercise the pure readiness evaluator and the deny-constraint
// matcher. They need no database: all DB-resolved signals are passed in.

func findCheck(r ReadinessReport, id string) (ReadinessCheck, bool) {
	for _, c := range r.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return ReadinessCheck{}, false
}

func baseInput() readinessInput {
	// A clean, submittable finding: in scope, verified L3, no dups, deny rules
	// present but not matched.
	return readinessInput{
		findingID:          10,
		name:               "IDOR in /api/orders/{id}",
		severity:           "high",
		vulnClass:          "IDOR",
		summary:            "Sequential object id lets any user read another user's order.",
		evidence:           "GET https://app.example.com/api/orders/1001 returns another user's data.",
		status:             db.FindingConfirmed,
		verificationStatus: db.VerificationVerified,
		poeLevel:           3,
		scopeRulesPresent:  true,
		scopeAllowed:       true,
		denyConstraints:    []string{"Do NOT report missing security headers without demonstrated exploitability"},
	}
}

func TestReadiness_CleanFindingRecommendsSubmit(t *testing.T) {
	r := evaluateFindingReadiness(baseInput())
	if r.Recommendation != ReadinessSubmit {
		t.Fatalf("recommendation = %q, want submit; checks=%+v", r.Recommendation, r.Checks)
	}
	if r.Overall != ReadinessPass {
		t.Fatalf("overall = %q, want pass", r.Overall)
	}
	if r.Disclaimer == "" || !strings.Contains(strings.ToLower(r.Disclaimer), "never submit") {
		t.Fatalf("disclaimer must state it never submits, got %q", r.Disclaimer)
	}
}

func TestReadiness_OutOfScopeRecommendsDrop(t *testing.T) {
	in := baseInput()
	in.scopeAllowed = false
	in.scopeReason = "Not in the task's allowed (whitelist) scope; testing is not permitted"
	r := evaluateFindingReadiness(in)
	if c, _ := findCheck(r, ReadinessCheckScope); c.Status != ReadinessFail {
		t.Fatalf("scope check = %q, want fail", c.Status)
	}
	if r.Recommendation != ReadinessDrop {
		t.Fatalf("recommendation = %q, want drop", r.Recommendation)
	}
}

func TestReadiness_LowPOERecommendsRevise(t *testing.T) {
	in := baseInput()
	in.poeLevel = 2
	in.verificationStatus = db.VerificationUnverified
	r := evaluateFindingReadiness(in)
	c, _ := findCheck(r, ReadinessCheckVerification)
	if c.Status != ReadinessFail {
		t.Fatalf("verification check = %q, want fail (below L3)", c.Status)
	}
	if r.Recommendation != ReadinessRevise {
		t.Fatalf("recommendation = %q, want revise", r.Recommendation)
	}
}

func TestReadiness_FalsePositiveVerificationFails(t *testing.T) {
	in := baseInput()
	in.verificationStatus = db.VerificationFalsePositive
	r := evaluateFindingReadiness(in)
	if c, _ := findCheck(r, ReadinessCheckVerification); c.Status != ReadinessFail {
		t.Fatalf("verification check = %q, want fail for false_positive", c.Status)
	}
}

func TestReadiness_VerifiedPendingStatusWarns(t *testing.T) {
	in := baseInput()
	in.verificationStatus = db.VerificationNotAssessed
	in.poeLevel = 3
	r := evaluateFindingReadiness(in)
	c, _ := findCheck(r, ReadinessCheckVerification)
	if c.Status != ReadinessWarn {
		t.Fatalf("verification check = %q, want warn (L3 but not verified)", c.Status)
	}
	if r.Recommendation != ReadinessRevise {
		t.Fatalf("recommendation = %q, want revise", r.Recommendation)
	}
}

func TestReadiness_ExactDuplicateRecommendsDrop(t *testing.T) {
	in := baseInput()
	in.dups = []readinessDup{{FindingID: 77, TaskID: 5, SameFinger: true, VulnClass: "IDOR"}}
	r := evaluateFindingReadiness(in)
	c, _ := findCheck(r, ReadinessCheckDedup)
	if c.Status != ReadinessFail {
		t.Fatalf("dedup check = %q, want fail", c.Status)
	}
	if !strings.Contains(c.Detail, "77") {
		t.Fatalf("dedup detail should name the duplicate, got %q", c.Detail)
	}
	if r.Recommendation != ReadinessDrop {
		t.Fatalf("recommendation = %q, want drop", r.Recommendation)
	}
}

func TestReadiness_SameClassDuplicateWarns(t *testing.T) {
	in := baseInput()
	in.dups = []readinessDup{{FindingID: 88, TaskID: 5, SameClass: true, VulnClass: "IDOR"}}
	r := evaluateFindingReadiness(in)
	c, _ := findCheck(r, ReadinessCheckDedup)
	if c.Status != ReadinessWarn {
		t.Fatalf("dedup check = %q, want warn", c.Status)
	}
	if r.Recommendation != ReadinessRevise {
		t.Fatalf("recommendation = %q, want revise", r.Recommendation)
	}
}

func TestReadiness_MarkedDuplicateFails(t *testing.T) {
	in := baseInput()
	in.dupMarked = true
	r := evaluateFindingReadiness(in)
	if c, _ := findCheck(r, ReadinessCheckDedup); c.Status != ReadinessFail {
		t.Fatalf("dedup check = %q, want fail for already-duplicate", c.Status)
	}
}

func TestReadiness_DenyConstraintMatchDrops(t *testing.T) {
	in := baseInput()
	in.name = "Missing Strict-Transport-Security header"
	in.vulnClass = "Security Misconfiguration"
	in.summary = "The response is missing the Strict-Transport-Security security header."
	in.severity = "medium"
	in.poeLevel = 1
	in.verificationStatus = db.VerificationUnverified
	in.denyConstraints = []string{
		"Do NOT report missing security headers or cookie flags without demonstrated exploitability",
	}
	r := evaluateFindingReadiness(in)
	c, _ := findCheck(r, ReadinessCheckDeny)
	if c.Status != ReadinessFail {
		t.Fatalf("deny check = %q, want fail; detail=%q", c.Status, c.Detail)
	}
	if r.Recommendation != ReadinessDrop {
		t.Fatalf("recommendation = %q, want drop", r.Recommendation)
	}
}

func TestReadiness_NoDenyConstraintsWarns(t *testing.T) {
	in := baseInput()
	in.denyConstraints = nil
	r := evaluateFindingReadiness(in)
	c, _ := findCheck(r, ReadinessCheckDeny)
	if c.Status != ReadinessWarn {
		t.Fatalf("deny check = %q, want warn when no constraints recorded", c.Status)
	}
	// A warn-only report (clean finding otherwise) recommends revise, not drop.
	if r.Recommendation == ReadinessDrop {
		t.Fatalf("recommendation should not be drop for a mere missing-constraints warn")
	}
}

func TestReadiness_NoScopeRulesWarns(t *testing.T) {
	in := baseInput()
	in.scopeRulesPresent = false
	r := evaluateFindingReadiness(in)
	if c, _ := findCheck(r, ReadinessCheckScope); c.Status != ReadinessWarn {
		t.Fatalf("scope check = %q, want warn when no rules configured", c.Status)
	}
}

func TestMatchDenyConstraints(t *testing.T) {
	cases := []struct {
		name       string
		findName   string
		vulnClass  string
		summary    string
		severity   string
		poe        int
		constraint string
		wantHit    bool
	}{
		{
			name:       "missing header matches header constraint",
			findName:   "Missing X-Frame-Options header",
			vulnClass:  "Security Misconfiguration",
			summary:    "x-frame-options header absent",
			severity:   "low",
			poe:        1,
			constraint: "Do NOT report missing security headers or cookie flags without demonstrated exploitability",
			wantHit:    true,
		},
		{
			name:       "rate limit matches rate-limit constraint",
			findName:   "No rate limiting on login",
			vulnClass:  "Rate Limiting",
			summary:    "brute force possible, no rate limit",
			severity:   "medium",
			poe:        2,
			constraint: "Do NOT report generic rate-limiting or brute-force without bypassing an existing control",
			wantHit:    true,
		},
		{
			name:       "spf matches mail constraint",
			findName:   "SPF record too permissive",
			vulnClass:  "Email Spoofing",
			summary:    "spf softfail ~all",
			severity:   "low",
			poe:        1,
			constraint: "Do NOT report mail infrastructure configuration issues (SPF, DKIM, DMARC)",
			wantHit:    true,
		},
		{
			name:       "real IDOR does not match header constraint",
			findName:   "IDOR in /api/orders",
			vulnClass:  "IDOR",
			summary:    "cross-object read",
			severity:   "high",
			poe:        3,
			constraint: "Do NOT report missing security headers without demonstrated exploitability",
			wantHit:    false,
		},
		{
			name:       "scanner constraint matches low-proof finding",
			findName:   "Outdated jQuery version",
			vulnClass:  "Vulnerable Component",
			summary:    "version disclosure",
			severity:   "low",
			poe:        1,
			constraint: "Do NOT submit automated scanner output without a working manual PoC",
			wantHit:    true,
		},
		{
			name:       "scanner constraint does not match L3-proven finding",
			findName:   "RCE via deserialization",
			vulnClass:  "RCE",
			summary:    "manual exploit chain",
			severity:   "critical",
			poe:        4,
			constraint: "Do NOT submit automated scanner output without a working manual PoC",
			wantHit:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := matchDenyConstraints(tc.findName, tc.vulnClass, tc.summary, tc.severity, tc.poe, []string{tc.constraint})
			got := len(hits) > 0
			if got != tc.wantHit {
				t.Fatalf("matchDenyConstraints hit = %v, want %v (hits=%v)", got, tc.wantHit, hits)
			}
		})
	}
}
