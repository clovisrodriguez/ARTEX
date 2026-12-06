package server

import (
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// =====================================================================
// PUT /api/companies/{id}/out-of-scope
// =====================================================================

// setCompanyOutOfScope replaces a company's out-of-scope list. Every entry is
// validated first; one bad entry rejects the request and nothing is written.
// The network entries are enforced globally right away (db.BlockingAssetRules).
func (s *Server) setCompanyOutOfScope(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid company id")
		return
	}
	var req struct {
		OutOfScope []db.OutOfScopeInput `json:"out_of_scope"`
	}
	if !decodeCompanyMutationRequest(w, r, &req) {
		return
	}
	saved, err := cs.ReplaceOutOfScope(id, req.OutOfScope)
	if err != nil {
		writeOutOfScopeErr(w, err)
		return
	}
	log.Printf("[company] #%d out-of-scope replaced: %d entries", id, len(saved))
	writeJSON(w, 200, map[string]any{"out_of_scope": saved, "count": len(saved)})
}

func writeOutOfScopeErr(w http.ResponseWriter, err error) {
	var verr *db.OutOfScopeValidationError
	switch {
	case errors.As(err, &verr):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": verr.Error(), "errors": verr.Errors})
	case errors.Is(err, db.ErrCompanyNotFound):
		writeErr(w, http.StatusNotFound, "company not found")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// parseBriefOutOfScope parses the out-of-scope lines of a task brief.
func parseBriefOutOfScope(lines []string) ([]db.CompanyOutOfScope, error) {
	inputs := make([]db.OutOfScopeInput, 0, len(lines))
	for _, l := range lines {
		inputs = append(inputs, db.OutOfScopeInput{Value: l})
	}
	return db.ParseOutOfScopeList(inputs)
}

// briefOutOfScopeRules turns the brief's network entries into task-level block
// rules (enforced by the target gate and the asset intent gate of this task).
func briefOutOfScopeRules(entries []db.CompanyOutOfScope) []taskInterceptRuleReq {
	var out []taskInterceptRuleReq
	for _, e := range entries {
		for _, r := range e.BlockRules("task brief") {
			out = append(out, taskInterceptRuleReq{Enabled: true, Action: "block", Kind: r.Kind, Pattern: r.Pattern, Note: r.Note})
		}
	}
	return out
}

// seedOutOfScopeConstraint writes one deny constraint listing what is out of
// scope for the task: the linked companies' lists and the task brief's own. The
// planner and every worker read it as a highest-priority rule, so they do not
// even try; the hard blocks stay in force regardless.
func (s *Server) seedOutOfScopeConstraint(t *Task, companyIDs []int64, brief []db.CompanyOutOfScope) {
	if t == nil || t.Store == nil {
		return
	}
	sources := map[string][]db.CompanyOutOfScope{}
	var order []string
	if cs := s.companyStore(); cs != nil {
		for _, id := range companyIDs {
			c, err := cs.GetCompany(id)
			if err != nil || c == nil {
				continue
			}
			list, err := cs.ListOutOfScope(id)
			if err != nil {
				log.Printf("[task] #%s: out-of-scope of company #%d not read: %v", t.ID, id, err)
				continue
			}
			if len(list) == 0 {
				continue
			}
			key := "company " + c.Name
			sources[key] = list
			order = append(order, key)
		}
	}
	if len(brief) > 0 {
		sources["task brief"] = brief
		order = append(order, "task brief")
	}
	text := db.OutOfScopeBrief(sources, order)
	if text == "" {
		return
	}
	if _, err := t.Store.AddConstraint("deny", text, "system"); err != nil {
		log.Printf("[task] #%s: failed to seed the out-of-scope constraint: %v", t.ID, err)
	}
}
