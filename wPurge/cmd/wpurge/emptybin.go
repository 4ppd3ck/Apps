package main

/* Empty bin.
 *
 * The one permanent action wPurge offers, reachable from the clean bar as
 * its own button instead of a rule card. It does not grow a second delete
 * path: it finds the OS's built-in Empty-the-Trash / Empty-the-Recycle-Bin
 * rule and runs it through cleanRules, alone, so the same guardrails apply
 * (an unreadable Trash is refused, never cleaned blind) and the run is
 * journalled like any other clean.
 */

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// emptyBinRule is the built-in rule that empties the Trash / Recycle Bin on
// this OS. Exactly one must match: with none there is nothing safe to run,
// and with several the button could not say which one it is about to run.
func emptyBinRule(db *RulesDB) (*Rule, error) {
	var found []*Rule
	for i := range db.Rules {
		r := &db.Rules[i]
		if r.Category != "Trash" || (r.Action != "delete" && !r.Permanent) {
			continue
		}
		if r.origin != originBuiltin && r.origin != originExtra {
			continue // only a signed, shipped rule may stand behind the button
		}
		found = append(found, r)
	}
	if len(found) != 1 {
		return nil, &appError{http.StatusNotImplemented,
			fmt.Sprintf("no single built-in Empty-bin rule for this OS (found %d)", len(found))}
	}
	return found[0], nil
}

// isBinRule recognizes the Empty-bin rule's result: the single permanent
// rule in the Trash category (the same match emptyBinRule makes on the DB).
func isBinRule(res RuleResult) bool {
	return res.Category == "Trash" && (res.Action == "delete" || res.Permanent)
}

func binNounFor(goos string) string {
	if goos == "windows" {
		return "Recycle Bin"
	}
	return "Trash"
}

// binInfo reads the bin's size out of the scan results. An unreadable bin
// (macOS privacy protection) is reported as unknown, never as empty.
func binInfo(results []RuleResult, noun string) BinInfo {
	info := BinInfo{Noun: noun}
	for _, res := range results {
		if !isBinRule(res) {
			continue
		}
		switch res.Status {
		case "ok":
			info.Bytes, info.Items, info.Readable = res.SizeBytes, res.FileCount, true
		case "command":
			info.Reason = "the Recycle Bin's size is not reported"
		default:
			info.Reason = res.Reason
		}
	}
	return info
}

// emptyBinPlan is what the confirm dialog shows before anything is deleted.
// A Trash the app cannot list comes back as an error with the rule's
// access hint, never as "0 bytes — go ahead".
func (s *server) emptyBinPlan() (map[string]any, error) {
	db, _, err := s.loadRules()
	if err != nil {
		return nil, err
	}
	rule, err := emptyBinRule(db)
	if err != nil {
		return nil, err
	}
	if !rule.enabled() {
		return nil, &appError{http.StatusBadRequest, "\"" + rule.Title + "\" is disabled in the rules file"}
	}
	res := scanRule(rule, resolveVars(db), homeDir())
	if res.Status != "ok" && res.Status != "command" {
		return nil, &appError{http.StatusForbidden,
			"\"" + rule.Title + "\" cannot run: " + res.Reason}
	}
	return map[string]any{"plan": res}, nil
}

func (s *server) emptyBin(confirm bool) (map[string]any, error) {
	plan, err := s.emptyBinPlan()
	if err != nil || !confirm {
		return plan, err
	}
	id := plan["plan"].(RuleResult).ID
	return s.cleanRules([]string{id}, true)
}

func (s *server) handleEmptyBin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "bad request body")
		return
	}
	result, err := s.emptyBin(req.Confirm)
	if err != nil {
		if ae, ok := err.(*appError); ok {
			fail(w, ae.code, ae.msg)
			return
		}
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}
