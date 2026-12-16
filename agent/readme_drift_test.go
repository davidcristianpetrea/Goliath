package agent

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// These tests keep human-facing docs in step with the source of truth
// (IMPROVEMENTS.md I-5 / R-TRIAGE-2). They read the repo files directly so a
// change to the FP rules or the Go version that forgets the README fails CI.

const (
	readmePath  = "../README.md"
	goModPath   = "../go.mod"
	fpGuardPath = "fp_guard.go"
)

// TestReadmeFPRuleCountMatchesCode asserts the "N-rule Deterministic FP Guard"
// number in the README equals the number of numbered rule comments in
// fp_guard.go. AssessFalsePositiveRisk documents each rule as a `// <n>. ...`
// comment numbered contiguously from 1; this counts them.
func TestReadmeFPRuleCountMatchesCode(t *testing.T) {
	guard, err := os.ReadFile(fpGuardPath)
	if err != nil {
		t.Fatalf("read %s: %v", fpGuardPath, err)
	}
	// Numbered rule comments are at one-tab indent inside AssessFalsePositiveRisk,
	// e.g. "\t// 1. Check bound ...". Continuation lines are not numbered.
	nums := regexp.MustCompile(`(?m)^\t// (\d+)\. `).FindAllStringSubmatch(string(guard), -1)
	if len(nums) == 0 {
		t.Fatal("found no numbered rule comments in fp_guard.go")
	}
	// The rules must be numbered 1..N with no gaps or repeats, so the count is
	// unambiguous.
	for i, m := range nums {
		got, _ := strconv.Atoi(m[1])
		if got != i+1 {
			t.Fatalf("rule comments are not contiguous: comment #%d is numbered %d", i+1, got)
		}
	}
	codeCount := len(nums)

	readme, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("read %s: %v", readmePath, err)
	}
	rm := regexp.MustCompile(`(\d+)-rule Deterministic FP Guard`).FindStringSubmatch(string(readme))
	if rm == nil {
		t.Fatal(`README is missing the "N-rule Deterministic FP Guard" phrase`)
	}
	readmeCount, _ := strconv.Atoi(rm[1])
	if readmeCount != codeCount {
		t.Fatalf("README says %d-rule FP Guard but fp_guard.go has %d numbered rules; update the README", readmeCount, codeCount)
	}
}

// TestReadmeGoBadgeMatchesGoMod asserts the Go version badge in the README
// equals the `go` directive in go.mod (the source of truth). go.mod is not
// bumped by this test; it only keeps the badge honest.
func TestReadmeGoBadgeMatchesGoMod(t *testing.T) {
	gomod, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("read %s: %v", goModPath, err)
	}
	gm := regexp.MustCompile(`(?m)^go (\S+)`).FindStringSubmatch(string(gomod))
	if gm == nil {
		t.Fatal("go.mod has no `go` directive")
	}
	goVersion := gm[1]

	readme, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("read %s: %v", readmePath, err)
	}
	bm := regexp.MustCompile(`shields\.io/badge/Go-([^-]+)-`).FindStringSubmatch(string(readme))
	if bm == nil {
		t.Fatal("README is missing the Go version badge")
	}
	if bm[1] != goVersion {
		t.Fatalf("README Go badge is %q but go.mod says %q; reconcile the badge (do not bump go.mod)", bm[1], goVersion)
	}
}
