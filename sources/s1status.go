package sources

import (
	"context"
	"fmt"
	"strings"
)

// Status changes for SentinelOne records. Threats and STAR alerts use their legacy incident
// endpoints; unified alerts use the alertTriggerActions mutation, which reports per alert.

// StatusSetter is implemented by sources whose records' status can be set from the console.
type StatusSetter interface {
	// Statuses lists the statuses a record can be set to (id = the console's own name).
	Statuses() []Option
	SetStatus(ctx context.Context, items []Alert, status string) []CloseResult
}

var s1Statuses = []Option{{ID: "new", Text: "New"}, {ID: "in_progress", Text: "In progress"}, {ID: "resolved", Text: "Resolved"}}

func (s *SentinelOne) Statuses() []Option { return s1Statuses }

// the value of each console status in each SentinelOne API
var s1StatusAPI = map[string][3]string{ // threats, STAR, unified
	"new":         {"unresolved", "NEW", "NEW"},
	"in_progress": {"in_progress", "IN_PROGRESS", "IN_PROGRESS"},
	"resolved":    {"resolved", "RESOLVED", "RESOLVED"},
}

func (s *SentinelOne) SetStatus(ctx context.Context, items []Alert, status string) []CloseResult {
	v, ok := s1StatusAPI[status]
	if !ok {
		return allFail(items, fmt.Errorf("unknown status %q", status))
	}
	threats, stars, uam := s.split(items)
	var out []CloseResult
	if status == "resolved" {
		// SentinelOne does not resolve a threat or STAR alert without an analyst verdict: it
		// answers with 0 records updated, so say why instead of sending it
		var keep []Alert
		for _, a := range append(threats, stars...) {
			if v := strings.ToLower(fmt.Sprint(a.Extra["analyst_verdict"])); v == "" || v == "undefined" || v == "<nil>" {
				out = append(out, CloseResult{UID: a.UID, Error: "SentinelOne resolves a threat only with an analyst verdict: use Close… (verdict + resolve)"})
			} else {
				keep = append(keep, a)
			}
		}
		threats, stars = nil, nil
		for _, a := range keep {
			if isStar(a) {
				stars = append(stars, a)
			} else {
				threats = append(threats, a)
			}
		}
	}
	if len(threats) > 0 {
		out = append(out, s.incident(ctx, threats, s1+"/threats", v[0])...)
	}
	if len(stars) > 0 {
		out = append(out, s.incident(ctx, stars, s1+"/cloud-detection/alerts", v[1])...)
	}
	if len(uam) > 0 {
		out = append(out, s.uamApply(ctx, uam, "S1/alert/statusUpdate", M{"status": M{"value": v[2]}})...)
	}
	return out
}

// split sorts records by the API that changes them.
func (s *SentinelOne) split(items []Alert) (threats, stars, uam []Alert) {
	for _, a := range items {
		switch {
		case isUnified(a):
			uam = append(uam, a)
		case isStar(a):
			stars = append(stars, a)
		default:
			threats = append(threats, a)
		}
	}
	return
}

// incident sets the incident status of threats or STAR alerts.
func (s *SentinelOne) incident(ctx context.Context, items []Alert, p, status string) []CloseResult {
	ids := make([]string, 0, len(items))
	for _, a := range items {
		ids = append(ids, a.ID)
	}
	res, err := s.c.do(ctx, "POST", p+"/incident", nil, M{"filter": M{"ids": ids}, "data": M{"incidentStatus": status}}, nil)
	if err != nil {
		return allFail(items, err)
	}
	if affected(res) == 0 {
		return allFail(items, fmt.Errorf("SentinelOne updated 0 records (already in this status, or it refused the change)"))
	}
	return allOK(items)
}

// uamApply runs one unified alert action and returns a result for each record: a failed alert
// gets SentinelOne's message, an alert that already had the value is OK.
func (s *SentinelOne) uamApply(ctx context.Context, items []Alert, action string, payload M) []CloseResult {
	ids := make([]string, 0, len(items))
	for _, a := range items {
		ids = append(ids, uamID(a))
	}
	q := `mutation($f: OrFilterSelectionInput, $a: [TriggerActionInput!]) { alertTriggerActions(filter: $f, actions: $a) {
		__typename
		... on ActionsTriggered { actions { actionId success { id } failure { id errorMessage errorType } skip { id skipMessage skipType } } }
		... on TriggerActionsError { errors { errorMessage } }
		... on TriggerActionsScheduled { executionId } } }`
	act := M{"id": action}
	if payload != nil {
		act["payload"] = payload
	}
	d, err := s.gql(ctx, q, M{"f": idFilter(ids), "a": []any{act}})
	if err != nil {
		return allFail(items, err)
	}
	r := obj(d, "alertTriggerActions")
	switch str(r, "__typename") {
	case "TriggerActionsError":
		var msg []string
		for _, e := range arr(r, "errors") {
			if em, ok := e.(M); ok {
				msg = append(msg, str(em, "errorMessage"))
			}
		}
		return allFail(items, fmt.Errorf("SentinelOne: %s", strings.Join(msg, "; ")))
	case "TriggerActionsScheduled":
		return allWarn(items, "SentinelOne scheduled the change; it may take a moment to show")
	}
	failed := map[string]string{}
	for _, x := range arr(r, "actions") {
		a, _ := x.(M)
		for _, f := range arr(a, "failure") {
			if fm, ok := f.(M); ok {
				failed[str(fm, "id")] = first(str(fm, "errorMessage"), str(fm, "errorType"), "failed")
			}
		}
	}
	out := make([]CloseResult, 0, len(items))
	for _, a := range items {
		if msg, bad := failed[uamID(a)]; bad {
			out = append(out, CloseResult{UID: a.UID, Error: "SentinelOne: " + msg})
		} else {
			out = append(out, CloseResult{UID: a.UID, OK: true})
		}
	}
	return out
}

// the console's verdicts as unified alert verdicts (the unified ones are more detailed)
var uamVerdicts = map[string]string{
	"true_positive":  "TRUE_POSITIVE_UNDEFINED",
	"false_positive": "FALSE_POSITIVE_UNDEFINED",
	"suspicious":     "TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS",
	"undefined":      "UNDEFINED",
}

// closeUAM sets the verdict, adds the note and resolves unified alerts; each step goes on with
// the alerts the previous one did not fail.
func (s *SentinelOne) closeUAM(ctx context.Context, items []Alert, verdict, note string) []CloseResult {
	v, ok := uamVerdicts[verdict] // a legacy id (older pages)
	if !ok {
		for _, o := range s1Verdicts {
			if o.ID == verdict {
				v, ok = verdict, true
			}
		}
	}
	if !ok {
		return allFail(items, fmt.Errorf("unknown verdict %q", verdict))
	}
	var out []CloseResult
	keep := func(res []CloseResult, step string) []Alert {
		byUID := map[string]Alert{}
		for _, a := range items {
			byUID[a.UID] = a
		}
		var next []Alert
		for _, r := range res {
			if r.OK {
				next = append(next, byUID[r.UID])
			} else {
				r.Error = step + ": " + r.Error
				out = append(out, r)
			}
		}
		return next
	}
	items = keep(s.uamApply(ctx, items, "S1/alert/analystVerdictUpdate", M{"analystVerdict": M{"value": v}}), "verdict")
	if len(items) > 0 && note != "" {
		items = keep(s.uamApply(ctx, items, "S1/alert/addNote", M{"note": M{"value": note}}), "note (verdict was already set)")
	}
	if len(items) > 0 {
		items = keep(s.uamApply(ctx, items, "S1/alert/statusUpdate", M{"status": M{"value": "RESOLVED"}}), "status (verdict was already set)")
	}
	return append(out, allOK(items)...)
}

// claimUAM sets unified alerts In progress and adds the note; when the status cannot be
// changed the note is still added and the record is taken in the console only.
func (s *SentinelOne) claimUAM(ctx context.Context, items []Alert, note string) []CloseResult {
	res := s.uamApply(ctx, items, "S1/alert/statusUpdate", M{"status": M{"value": "IN_PROGRESS"}})
	nerr := s.uamNote(ctx, items, note)
	for i := range res {
		switch {
		case !res[i].OK && nerr == nil:
			res[i] = CloseResult{UID: res[i].UID, OK: true, Warning: "status not changed in SentinelOne (" + res[i].Error + "); a note with your name was added"}
		case !res[i].OK:
			res[i] = CloseResult{UID: res[i].UID, OK: true, Warning: "taken in the console only; SentinelOne refused the status (" + res[i].Error + ") and the note (" + nerr.Error() + ")"}
		case nerr != nil:
			res[i].Warning = "set In progress, but the note could not be added: " + nerr.Error()
		}
	}
	return res
}
