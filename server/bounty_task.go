package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// createBountyTaskReq creates a task from an operator-reviewed bounty brief. The
// security-critical brief→scope mapping (out-of-scope block rules, in-scope
// exemption pre-seeding, and the default-on target gate) is performed here,
// server-side, so a UI bug cannot weaken scope enforcement and the behaviour is
// covered by Go tests (see bounty_scope.go / bounty_scope_test.go).
type createBountyTaskReq struct {
	Name             string                   `json:"name"`
	CategoryID       *int64                   `json:"category_id,omitempty"`
	Description      string                   `json:"description"`
	Goal             string                   `json:"goal"`
	InScope          []ParsedBountyAsset      `json:"in_scope"`
	OutOfScope       []ParsedBountyAsset      `json:"out_of_scope"`
	DenyConstraints  []string                 `json:"deny_constraints,omitempty"`
	AllowConstraints []string                 `json:"allow_constraints,omitempty"`
	Credentials      []ParsedBountyCredential `json:"credentials,omitempty"`
	CompanyIDs       []int64                  `json:"company_ids,omitempty"`
	LLMProfileIDs    []int64                  `json:"llm_profile_ids,omitempty"`
	TimeoutSeconds   int                      `json:"timeout_seconds"`
	// EnforceAllowlist emits in-scope allow rules (finding-gate scope). nil = on.
	EnforceAllowlist *bool `json:"enforce_allowlist,omitempty"`
	// TargetGate is the operator's explicit choice. Omitted/null defaults the gate
	// ON for a brief-created task (I-1); false opts out.
	TargetGate *bool `json:"target_gate,omitempty"`
	Paused     bool  `json:"paused,omitempty"`
}

func (s *Server) createTaskFromBounty(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBountyParseBytes+64*1024)
	var req createBountyTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = strings.TrimSpace(req.Name)
		if req.Description == "" {
			req.Description = "Bug bounty task"
		}
	}
	if err := goalGateCheck(req.Goal); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, "invalid linked companies")
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}

	// Piece 1: out-of-scope assets become host/CIDR/IP block rules (not fragile
	// URL rules). Piece 2 (allow side): in-scope assets become allow rules for
	// the finding gate, unless the operator turned the allowlist off.
	var rules []db.TaskInterceptRuleInput
	for _, a := range req.OutOfScope {
		rules = append(rules, bountyBlockRules(a)...)
	}
	enforceAllow := req.EnforceAllowlist == nil || *req.EnforceAllowlist
	if enforceAllow {
		for _, a := range req.InScope {
			rules = append(rules, bountyAllowRules(a)...)
		}
	}
	blockCount := 0
	for _, rr := range rules {
		if rr.Action == "block" {
			blockCount++
		}
	}

	// Piece 3: a brief-created task defaults the target gate ON (operator may opt
	// out via target_gate:false).
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name:           strings.TrimSpace(req.Name),
		CategoryID:     req.CategoryID,
		CompanyIDs:     companyIDs,
		LLMProfileIDs:  req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds,
		InterceptRules: rules,
		TargetGate:     req.TargetGate,
		FromBounty:     true,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
	gateOn := t.targetGate.Load()

	// Piece 2 (pre-seed): with the gate on, exempt each concrete in-scope host on
	// the standard web ports so in-scope traffic flows without a per-host approval
	// storm. These are written PER-TASK (SH-1), not into the global exemption
	// list, so an in-scope host of this program never exempts the same host in
	// another gated task, and the task's seeds are torn down when the task is
	// deleted. Best-effort: a failure to pre-seed never loses the created task, it
	// only means those hosts raise an approval on first contact.
	var exemptWarning string
	seeded := bountyInScopeExemptions(req.InScope)
	var seededN int
	if gateOn && len(seeded) > 0 {
		stored, exErr := s.m.interceptor.AddTaskExemptions(taskNum, seeded, "system")
		if exErr != nil {
			exemptWarning = "could not pre-seed in-scope exemptions: " + exErr.Error()
		}
		seededN = len(stored)
	}

	// Range boundary: seed task_scope from in-scope assets (best-effort per item).
	if as := s.m.Assets(); as != nil {
		for _, a := range req.InScope {
			if kind, value, reason, ok := bountyTaskScope(a); ok {
				if _, serr := as.AddAgentScope(taskNum, kind, value, reason, "manual"); serr != nil {
					log.Printf("[bounty] task #%s scope %s=%q skipped: %v", t.ID, kind, value, serr)
				}
			}
		}
	}

	// Operation constraints (deny/allow rules of engagement) and test credentials.
	if t.Store != nil {
		for _, c := range req.DenyConstraints {
			if c = strings.TrimSpace(c); c != "" {
				_, _ = t.Store.AddConstraint("deny", c, "user")
			}
		}
		for _, c := range req.AllowConstraints {
			if c = strings.TrimSpace(c); c != "" {
				_, _ = t.Store.AddConstraint("allow", c, "user")
			}
		}
	}
	for _, c := range req.Credentials {
		domain, user := strings.TrimSpace(c.Domain), strings.TrimSpace(c.Username)
		if domain == "" || user == "" {
			continue
		}
		if _, cerr := s.m.PG().UpsertTaskCredential(taskNum, db.TaskCredentialInput{
			Domain: domain, Username: user, Password: c.Password, Source: "user", Note: c.Note,
		}); cerr != nil {
			log.Printf("[bounty] task #%s credential for %q skipped: %v", t.ID, domain, cerr)
		}
	}

	log.Printf("[task] created bounty task #%s «%s» (%s)", t.ID, req.Name,
		bountyScopeSummary(blockCount, len(rules)-blockCount, seededN, gateOn))

	s.launchTask(t, req.Description+" "+req.Goal, false)
	if req.Paused {
		if perr := s.m.SetTaskPaused(t.ID, true); perr != nil {
			log.Printf("[bounty] task #%s pause-on-create skipped: %v", t.ID, perr)
		}
	}

	resp := map[string]any{
		"task":                taskDTO(t, s.resolvedTaskStatus(t)),
		"target_gate":         gateOn,
		"block_rules":         blockCount,
		"in_scope_exemptions": seededN,
	}
	if exemptWarning != "" {
		resp["exemption_warning"] = exemptWarning
	}
	writeJSON(w, 201, resp)
}
