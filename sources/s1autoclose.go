package sources

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Automatic closing of test traffic (auto_close): every poll, the open records of the configured
// sites (a breach-and-attack simulation site) are given a true-positive verdict,
// noted and resolved in SentinelOne. The records are not listed and picked one by one: the calls
// carry a filter (site, open status, created before a cut-off), so SentinelOne finds them itself.
// SentinelOne refuses a threat action that matches more than 5000 threats, so a pass takes the
// oldest records up to Batch (at most 4500) and leaves the rest to the next poll.

// AutoCloser is implemented by sources that close some records by themselves.
type AutoCloser interface {
	AutoClose(ctx context.Context, alerts []Alert) AutoCloseRun
}

// AutoCloseRun is the result of one pass. Count is the number of records SentinelOne reported
// closed; Closed are the uids of the listed records that the pass covered.
type AutoCloseRun struct {
	Count    int
	Closed   []string
	Failed   int
	Errors   []string
	Warnings []string
}

const (
	autoNote = "[Pyramid] auto-closed: test site (breach-and-attack simulation), verdict true positive"
	autoMax  = 4500
	// autoSettle: records younger than this are left to the next pass, so SentinelOne has
	// finished writing them before they are closed.
	autoSettle = 2 * time.Minute
	// autoPendingMax: how long a pass waits for SentinelOne to finish the previous pass's job
	// before sending the same records again.
	autoPendingMax = 30 * time.Minute
)

func foldKey(s string) string {
	r := strings.NewReplacer("ç", "c", "ğ", "g", "ı", "i", "ö", "o", "ş", "s", "ü", "u", "̇", "")
	return r.Replace(strings.ToLower(strings.Join(strings.Fields(s), " ")))
}

func (s *SentinelOne) AutoClose(ctx context.Context, alerts []Alert) AutoCloseRun {
	var run AutoCloseRun
	ac := s.cfg.AutoClose
	if ac == nil || len(ac.Sites) == 0 {
		return run
	}
	want := map[string]bool{}
	for _, x := range ac.Sites {
		want[foldKey(x)] = true
	}
	var ids []string
	for id, name := range s.siteNames(ctx) {
		if want[foldKey(name)] {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		run.Errors = append(run.Errors, fmt.Sprintf("no SentinelOne site named %s", strings.Join(ac.Sites, ", ")))
		return run
	}
	batch := ac.Batch
	if batch <= 0 || batch > autoMax {
		batch = autoMax
	}
	cutoff := time.Now().Add(-autoSettle).UTC().Truncate(time.Second)
	uamVerdict := "TRUE_POSITIVE_BENIGN"
	if ac.Verdict == "true_positive" {
		uamVerdict = "TRUE_POSITIVE_UNDEFINED"
	}

	// Unified alerts first: resolving one with a verdict also resolves its threat (verdict
	// true_positive) and its note shows on the threat, so every record gets the note once.
	// Threats are only taken when no unified alert is left open: those threats have none.
	var threatsTo, uamTo time.Time
	uamOpen := int64(0)
	if p := s.acPending; !p.to.IsZero() {
		// the last pass's job may still be running in SentinelOne: sending the same records
		// again would write the note twice, so wait until it is done (or clearly stuck)
		n, err := s.uamCounter(ids).count(ctx, p.to)
		if err == nil && n > 0 && time.Since(p.at) < autoPendingMax {
			run.Warnings = append(run.Warnings, fmt.Sprintf("unified alerts: waiting for SentinelOne to finish the last job (%d left)", n))
			return run
		}
		s.acPending.to = time.Time{}
	}
	if s.unifiedOn() {
		to, n, err := s.autoSlice(ctx, s.uamCounter(ids), cutoff, batch)
		uamOpen = n
		if err != nil {
			uamOpen = 1
			run.Errors = append(run.Errors, "unified alerts: "+err.Error())
		} else if n > 0 {
			c, fail, warn, err := s.autoUnified(ctx, ids, to, n, uamVerdict)
			run.Count += c
			run.Failed += fail
			if warn != "" {
				run.Warnings = append(run.Warnings, "unified alerts: "+warn)
			}
			if err != nil {
				run.Errors = append(run.Errors, "unified alerts: "+err.Error())
			} else if c > 0 {
				uamTo = to
				s.acPending.to, s.acPending.at = to, time.Now()
			}
		}
	}
	if uamOpen == 0 {
		tcut := cutoff.Add(-autoSettle) // a little older still: their unified alert had time to close them
		if to, n, err := s.autoSlice(ctx, s.threatCounter(ids), tcut, batch); err != nil {
			run.Errors = append(run.Errors, "threats: "+err.Error())
		} else if n > 0 {
			if c, err := s.autoThreats(ctx, ids, to, &run); err != nil {
				run.Failed += int(n)
				run.Errors = append(run.Errors, "threats: "+err.Error())
			} else {
				run.Count += c
				threatsTo = to
			}
		}
	}

	// the listed records the pass covered leave the list now, not at the next poll
	for _, a := range alerts {
		if a.Site == "" || !want[foldKey(a.Site)] || strings.EqualFold(a.Status, "resolved") || isStar(a) {
			continue
		}
		t, err := time.Parse(time.RFC3339, a.FirstSeen)
		if err != nil {
			continue
		}
		if to := threatsTo; isUnified(a) {
			to = uamTo
			if !to.IsZero() && t.Before(to) {
				run.Closed = append(run.Closed, a.UID)
			}
		} else if !to.IsZero() && t.Before(to) {
			run.Closed = append(run.Closed, a.UID)
		}
	}
	return run
}

// counter counts the open records created before "to" and finds the oldest one.
type counter struct {
	count  func(ctx context.Context, to time.Time) (int64, error)
	oldest func(ctx context.Context) (time.Time, error)
}

// autoSlice returns the latest cut-off "to" (at most cutoff) before which at most max open
// records were created, and their number: the oldest records first, in one action's limit.
func (s *SentinelOne) autoSlice(ctx context.Context, c counter, cutoff time.Time, max int) (time.Time, int64, error) {
	n, err := c.count(ctx, cutoff)
	if err != nil || n <= int64(max) {
		return cutoff, n, err
	}
	lo, err := c.oldest(ctx)
	if err != nil {
		return time.Time{}, 0, err
	}
	hi := cutoff
	var best time.Time
	var bestN int64
	for i := 0; i < 40 && hi.Sub(lo) > time.Second; i++ {
		mid := lo.Add(hi.Sub(lo) / 2).Truncate(time.Second)
		if !mid.After(lo) {
			break
		}
		m, err := c.count(ctx, mid)
		if err != nil {
			return time.Time{}, 0, err
		}
		if m > int64(max) {
			hi = mid
		} else {
			lo, best, bestN = mid, mid, m
		}
	}
	if bestN == 0 {
		return time.Time{}, 0, fmt.Errorf("more than %d open records within one second; close them in the console", max)
	}
	return best, bestN, nil
}

func (s *SentinelOne) threatFilter(ids []string, to time.Time) (M, url.Values) {
	f := M{"siteIds": ids, "incidentStatuses": []string{"unresolved", "in_progress"}, "createdAt__lt": to.Format(time.RFC3339)}
	q := url.Values{"siteIds": {strings.Join(ids, ",")}, "incidentStatuses": {"unresolved,in_progress"}, "limit": {"1"}}
	if !to.IsZero() {
		q.Set("createdAt__lt", to.Format(time.RFC3339))
	}
	return f, q
}

func (s *SentinelOne) threatCounter(ids []string) counter {
	return counter{
		count: func(ctx context.Context, to time.Time) (int64, error) {
			_, q := s.threatFilter(ids, to)
			m, err := s.c.getM(ctx, s1+"/threats", q)
			if err != nil {
				return 0, err
			}
			return numOr(obj(m, "pagination"), "totalItems", 0), nil
		},
		oldest: func(ctx context.Context) (time.Time, error) {
			_, q := s.threatFilter(ids, time.Time{})
			q.Set("sortBy", "createdAt")
			q.Set("sortOrder", "asc")
			m, err := s.c.getM(ctx, s1+"/threats", q)
			if err != nil {
				return time.Time{}, err
			}
			for _, x := range arr(m, "data") {
				t, _ := x.(M)
				return time.Parse(time.RFC3339, toISO(first(str(obj(t, "threatInfo"), "createdAt"), str(t, "createdAt"))))
			}
			return time.Time{}, fmt.Errorf("no open threat found")
		},
	}
}

// autoThreats gives the open threats created before "to" a verdict and a note and resolves them.
// Only threats without a unified alert get here (see AutoClose), so the note is not written twice.
func (s *SentinelOne) autoThreats(ctx context.Context, ids []string, to time.Time, run *AutoCloseRun) (int, error) {
	f, _ := s.threatFilter(ids, to)
	if _, err := s.c.do(ctx, "POST", s1+"/threats/analyst-verdict", nil, M{"filter": f, "data": M{"analystVerdict": "true_positive"}}, nil); err != nil {
		return 0, fmt.Errorf("verdict: %w", err)
	}
	if _, err := s.c.do(ctx, "POST", s1+"/threats/notes", nil, M{"filter": f, "data": M{"text": autoNote}}, nil); err != nil {
		run.Warnings = append(run.Warnings, "threat note: "+err.Error())
	}
	res, err := s.c.do(ctx, "POST", s1+"/threats/incident", nil, M{"filter": f, "data": M{"incidentStatus": "resolved"}}, nil)
	if err != nil {
		return 0, fmt.Errorf("resolve: %w", err)
	}
	return int(max(affected(res), 0)), nil
}

func uamOpenFilters(to time.Time) []any {
	f := []any{M{"fieldId": "status", "stringIn": M{"values": []string{"NEW", "IN_PROGRESS"}}}}
	if !to.IsZero() {
		f = append(f, M{"fieldId": "detectedAt", "dateTimeRange": M{"end": to.UnixMilli()}})
	}
	return f
}

func (s *SentinelOne) uamCounter(ids []string) counter {
	scope := M{"scopeIds": ids, "scopeType": "SITE"}
	return counter{
		count: func(ctx context.Context, to time.Time) (int64, error) {
			d, err := s.gql(ctx, `query($f: [FilterInput!], $s: ScopeSelectorInput) { alerts(first: 1, filters: $f, scope: $s) { totalCount } }`,
				M{"f": uamOpenFilters(to), "s": scope})
			if err != nil {
				return 0, err
			}
			return numOr(obj(d, "alerts"), "totalCount", 0), nil
		},
		oldest: func(ctx context.Context) (time.Time, error) {
			d, err := s.gql(ctx, `query($f: [FilterInput!], $s: ScopeSelectorInput) {
				alerts(first: 1, filters: $f, scope: $s, sort: {by: "detectedAt", order: ASC}) { edges { node { detectedAt } } } }`,
				M{"f": uamOpenFilters(time.Time{}), "s": scope})
			if err != nil {
				return time.Time{}, err
			}
			for _, e := range arr(obj(d, "alerts"), "edges") {
				em, _ := e.(M)
				return time.Parse(time.RFC3339, toISO(str(obj(em, "node"), "detectedAt")))
			}
			return time.Time{}, fmt.Errorf("no open unified alert found")
		},
	}
}

// autoUnified sends verdict, note and resolve for the open unified alerts detected before "to" in
// one call, so SentinelOne runs them as one job and in this order. A large set is scheduled (run
// later by SentinelOne): it is counted as closed. A busy scheduler ("Failed to schedule actions")
// is a warning: nothing was changed, and the next pass tries again.
func (s *SentinelOne) autoUnified(ctx context.Context, ids []string, to time.Time, n int64, verdict string) (closed, failed int, warn string, err error) {
	q := `mutation($f: OrFilterSelectionInput, $s: ScopeSelectorInput, $a: [TriggerActionInput!]) {
		alertTriggerActions(filter: $f, scope: $s, actions: $a) {
		__typename
		... on ActionsTriggered { actions { actionId success { id } failure { id errorMessage errorType } skip { id skipMessage skipType } } }
		... on TriggerActionsError { errors { errorMessage } }
		... on TriggerActionsScheduled { executionId } } }`
	acts := []any{
		M{"id": "S1/alert/analystVerdictUpdate", "payload": M{"analystVerdict": M{"value": verdict}}},
		M{"id": "S1/alert/addNote", "payload": M{"note": M{"value": autoNote}}},
		M{"id": "S1/alert/statusUpdate", "payload": M{"status": M{"value": "RESOLVED"}}},
	}
	f := M{"or": []any{M{"and": uamOpenFilters(to)}}}
	d, err := s.gql(ctx, q, M{"f": f, "s": M{"scopeIds": ids, "scopeType": "SITE"}, "a": acts})
	if err != nil {
		return 0, int(n), "", err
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
		m := strings.Join(msg, "; ")
		switch l := strings.ToLower(m); {
		case strings.Contains(l, "actions running"):
			// started, but SentinelOne did not wait for the result: counted as closed
			return int(n), 0, "", nil
		case strings.Contains(l, "schedule"):
			return 0, 0, "SentinelOne is busy (" + m + "), next pass", nil
		}
		return 0, int(n), "", fmt.Errorf("SentinelOne: %s", m)
	case "TriggerActionsScheduled":
		return int(n), 0, "", nil
	}
	// ran at once: the status step tells what was resolved; a skip there is a record that was
	// already resolved (the unified alert of a threat closed above)
	var msg []string
	for _, x := range arr(r, "actions") {
		a, _ := x.(M)
		for _, fl := range arr(a, "failure") {
			if fm, ok := fl.(M); ok {
				msg = appendOnce(msg, str(a, "actionId")+": "+first(str(fm, "errorMessage"), str(fm, "errorType"), "failed"))
			}
		}
		if str(a, "actionId") == "S1/alert/statusUpdate" {
			closed = len(arr(a, "success"))
			failed = len(arr(a, "failure"))
		}
	}
	if len(msg) > 0 {
		warn = strings.Join(msg, "; ")
	}
	return closed, failed, warn, nil
}

func appendOnce(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}
