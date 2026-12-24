package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// I-4: FP-guard regression eval.
//
// A labelled, synthetic corpus of findings (true positives / false positives) is
// run through the real AssessFalsePositiveRisk, and precision/recall of the
// "downgrade = likely false positive" decision is asserted against floors. This
// turns a silent regression in the FP-guard heuristics or their weights (the
// score thresholds in fp_guard.go) into a failing test.
//
// Detector convention: the positive class is "flagged as a false positive"
// (FPGateResult.Downgrade == true).
//   - true positive  (TP): an fp-labelled case that is downgraded (correct catch)
//   - false positive (FP): a tp-labelled case that is downgraded (false alarm —
//     a real finding wrongly suppressed; the most expensive error)
//   - false negative (FN): an fp-labelled case that is not downgraded (missed FP)
//
// Precision guards against suppressing real findings; recall guards against the
// guard going slack and letting scanner noise through.
//
// A third label, "weak", covers single-signal classes the guard rates
// sub-threshold by design (score 30-44: noticed but not auto-downgraded, left
// for human/LLM review). Those are excluded from precision/recall and asserted
// separately to still carry a non-zero risk score with a reason, so a weight
// regression that zeroes them out is still caught.
const (
	fpGuardPrecisionFloor = 0.95
	fpGuardRecallFloor    = 0.90
	fpGuardWeakScoreFloor = 1
)

// Minimum corpus composition. Precision/recall can be satisfied vacuously if a
// whole label class is dropped (e.g. remove every tp case and precision stays
// 1.0 with nothing to suppress). These floors sit just below the current corpus
// counts (tp=12, fp=12, weak=4, 17 distinct vuln_class) so the eval passes today
// but fails loudly if a corpus edit erodes a class — keeping the guard honestly
// exercised across positives, false alarms, and the sub-threshold weak band.
const (
	fpGuardMinTPCases       = 8
	fpGuardMinFPCases       = 8
	fpGuardMinWeakCases     = 3
	fpGuardMinDistinctClass = 12
)

type fpCorpusCase struct {
	ID             string   `json:"id"`
	Label          string   `json:"label"` // "tp" (real finding) | "fp" (false positive)
	Note           string   `json:"note"`
	Name           string   `json:"name"`
	VulnClass      string   `json:"vuln_class"`
	Severity       string   `json:"severity"`
	Summary        string   `json:"summary"`
	Evidence       string   `json:"evidence"`
	POELevel       int      `json:"poe_level"`
	Quotes         []string `json:"quotes"`
	ProofBodies    []string `json:"proof_bodies"`
	BaselineBodies []string `json:"baseline_bodies"`
}

type fpCorpus struct {
	Cases []fpCorpusCase `json:"cases"`
}

func (c fpCorpusCase) input() FPGateInput {
	return FPGateInput{
		Name:           c.Name,
		VulnClass:      c.VulnClass,
		Severity:       c.Severity,
		Summary:        c.Summary,
		Evidence:       c.Evidence,
		POELevel:       c.POELevel,
		Quotes:         c.Quotes,
		ProofBodies:    c.ProofBodies,
		BaselineBodies: c.BaselineBodies,
	}
}

func loadFPCorpus(t *testing.T) fpCorpus {
	t.Helper()
	path := filepath.Join("..", "scripts", "benchmark", "fp_guard_corpus", "corpus.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read corpus %s: %v", path, err)
	}
	var corpus fpCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	if len(corpus.Cases) == 0 {
		t.Fatal("corpus is empty")
	}
	return corpus
}

func TestFPGuardRegressionCorpus(t *testing.T) {
	corpus := loadFPCorpus(t)

	var tp, fp, fn, tn int
	labelCounts := make(map[string]int, 3)
	vulnClasses := make(map[string]struct{})
	seen := make(map[string]bool, len(corpus.Cases))
	for _, c := range corpus.Cases {
		if c.ID == "" {
			t.Fatalf("corpus case missing id: %+v", c)
		}
		if seen[c.ID] {
			t.Fatalf("duplicate corpus case id %q", c.ID)
		}
		seen[c.ID] = true
		if c.Label != "tp" && c.Label != "fp" && c.Label != "weak" {
			t.Fatalf("case %q has invalid label %q (want tp|fp|weak)", c.ID, c.Label)
		}
		labelCounts[c.Label]++
		if vc := c.VulnClass; vc != "" {
			vulnClasses[vc] = struct{}{}
		}

		res := AssessFalsePositiveRisk(c.input())
		switch {
		case c.Label == "weak":
			if res.RiskScore < fpGuardWeakScoreFloor || len(res.Reasons) == 0 {
				t.Errorf("WEAK signal not noticed: %s (%s) score=%d reasons=%v; the guard stopped flagging this class",
					c.ID, c.Note, res.RiskScore, res.Reasons)
			}
		case c.Label == "fp" && res.Downgrade:
			tp++
		case c.Label == "fp" && !res.Downgrade:
			fn++
			t.Errorf("MISSED FP: %s (%s) score=%d reasons=%v", c.ID, c.Note, res.RiskScore, res.Reasons)
		case c.Label == "tp" && res.Downgrade:
			fp++
			t.Errorf("FALSE ALARM: real finding %s (%s) was downgraded; score=%d reasons=%v",
				c.ID, c.Note, res.RiskScore, res.Reasons)
		default:
			tn++
		}
	}

	precision := 1.0
	if tp+fp > 0 {
		precision = float64(tp) / float64(tp+fp)
	}
	recall := 1.0
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}

	t.Logf("FP-guard corpus: cases=%d tp=%d fp=%d fn=%d tn=%d precision=%.3f recall=%.3f",
		len(corpus.Cases), tp, fp, fn, tn, precision, recall)

	if precision < fpGuardPrecisionFloor {
		t.Errorf("FP-guard precision %.3f below floor %.2f (real findings are being suppressed)", precision, fpGuardPrecisionFloor)
	}
	if recall < fpGuardRecallFloor {
		t.Errorf("FP-guard recall %.3f below floor %.2f (known false positives are slipping through)", recall, fpGuardRecallFloor)
	}

	// Minimum per-class coverage: a corpus that loses an entire label class could
	// still satisfy precision/recall vacuously. Fail if any class is eroded below
	// its floor so the eval cannot pass on a gutted corpus.
	if labelCounts["tp"] < fpGuardMinTPCases {
		t.Errorf("corpus has %d tp cases, want >= %d (true-positive coverage eroded)", labelCounts["tp"], fpGuardMinTPCases)
	}
	if labelCounts["fp"] < fpGuardMinFPCases {
		t.Errorf("corpus has %d fp cases, want >= %d (false-positive coverage eroded)", labelCounts["fp"], fpGuardMinFPCases)
	}
	if labelCounts["weak"] < fpGuardMinWeakCases {
		t.Errorf("corpus has %d weak cases, want >= %d (weak-signal coverage eroded)", labelCounts["weak"], fpGuardMinWeakCases)
	}
	if len(vulnClasses) < fpGuardMinDistinctClass {
		t.Errorf("corpus covers %d distinct vuln_class values, want >= %d (class diversity eroded)", len(vulnClasses), fpGuardMinDistinctClass)
	}
}
