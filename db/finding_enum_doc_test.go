package db

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// findings.status and findings.verification_status carry NO database CHECK
// constraint (by design: additive values must not require a migration). The Go
// server-side whitelist is therefore the only guard against a typo or drift.
//
// This test is the belt-and-suspenders for that design (IMPROVEMENTS.md I-11 /
// R-FIND-2): it parses the documented value sets out of
// docs/subsystems/finding-pipeline.md and asserts they EXACTLY match the Go
// whitelists built from the exported constants. A typo or drift on either side
// (the doc or the code) fails CI.
//
// If you intentionally add a value: add the constant, add it to the matching
// whitelist switch (ValidFindingStatus / ValidVerificationStatus), add it to the
// documented set in finding-pipeline.md, AND add it to the slice below.

const findingPipelineDoc = "../docs/subsystems/finding-pipeline.md"

// codeFindingStatuses mirrors the ValidFindingStatus switch via the exported
// constants, so a constant whose value is mistyped is caught against the doc.
var codeFindingStatuses = []string{
	FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
	FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted,
}

var codeVerificationStatuses = []string{
	VerificationVerified, VerificationUnverified, VerificationBlocked,
	VerificationNotAssessed, VerificationFalsePositive,
}

// docValueSet returns the slash-separated value list that appears inside the
// first backtick group after the given marker in the markdown document. The list
// may span physical lines (the doc wraps it), so newlines are treated as spaces.
func docValueSet(t *testing.T, doc, marker string) []string {
	t.Helper()
	idx := strings.Index(doc, marker)
	if idx < 0 {
		t.Fatalf("marker %q not found in %s", marker, findingPipelineDoc)
	}
	rest := doc[idx+len(marker):]
	// First backtick-delimited group after the marker.
	m := regexp.MustCompile("`([^`]+)`").FindStringSubmatch(rest)
	if m == nil {
		t.Fatalf("no backtick-delimited value list after marker %q", marker)
	}
	var out []string
	for _, v := range strings.Split(m[1], "/") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func assertSameSet(t *testing.T, label string, code, doc []string) {
	t.Helper()
	cs := append([]string(nil), code...)
	ds := append([]string(nil), doc...)
	sort.Strings(cs)
	sort.Strings(ds)
	if strings.Join(cs, ",") != strings.Join(ds, ",") {
		t.Fatalf("%s: code whitelist and documented set differ\n  code: %v\n  doc:  %v", label, cs, ds)
	}
}

func TestFindingStatusEnumMatchesDoc(t *testing.T) {
	raw, err := os.ReadFile(findingPipelineDoc)
	if err != nil {
		t.Fatalf("read %s: %v", findingPipelineDoc, err)
	}
	doc := string(raw)

	// findings.status
	docStatus := docValueSet(t, doc, "human disposition:")
	assertSameSet(t, "findings.status", codeFindingStatuses, docStatus)
	for _, s := range codeFindingStatuses {
		if !ValidFindingStatus(s) {
			t.Errorf("ValidFindingStatus(%q) = false; the whitelist switch is missing a documented value", s)
		}
	}

	// findings.verification_status
	docVerif := docValueSet(t, doc, "machine-checked:")
	assertSameSet(t, "findings.verification_status", codeVerificationStatuses, docVerif)
	for _, s := range codeVerificationStatuses {
		if !ValidVerificationStatus(s) {
			t.Errorf("ValidVerificationStatus(%q) = false; the whitelist switch is missing a documented value", s)
		}
	}

	// Sanity: the whitelists are closed (reject an unknown value), so the match
	// above is meaningful and not a pair of accept-everything functions.
	if ValidFindingStatus("definitely_not_a_status") {
		t.Error("ValidFindingStatus accepted an unknown value; whitelist is not closed")
	}
	if ValidVerificationStatus("definitely_not_a_status") {
		t.Error("ValidVerificationStatus accepted an unknown value; whitelist is not closed")
	}
}
