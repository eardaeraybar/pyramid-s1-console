package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// SentinelOne Unified Alert Management (the console's "Alerts" page). It holds detections that the
// legacy /threats and /cloud-detection/alerts endpoints do not return, such as Anomaly Detection,
// CWS, and STAR alerts raised since the console moved STAR to unified alerts. It is read over the
// GraphQL API. Records that are also a legacy threat or STAR alert (same externalId) are skipped,
// so each detection is listed once, through the endpoint that can act on it.

const uamPath = s1 + "/unifiedalerts/graphql"

const uamFields = `id externalId name description severity status result analystVerdict classification storylineId
	createdAt updatedAt detectedAt firstSeenAt lastSeenAt detectionSource { product vendor }
	assets { name agentUuid lastLoggedInUser osType category }
	assignee { userId fullName email } process { cmdLine parentName file { name path sha1 } }`

func (s *SentinelOne) unifiedOn() bool { return s.cfg.UnifiedAlerts == nil || *s.cfg.UnifiedAlerts }

// gql runs one read-only GraphQL query; GraphQL errors (sent with HTTP 200) are returned as errors.
func (s *SentinelOne) gql(ctx context.Context, query string, vars M) (M, error) {
	res, err := s.c.do(ctx, "POST", uamPath, nil, M{"query": query, "variables": vars}, nil)
	if err != nil {
		return nil, err
	}
	m, _ := res.(M)
	if errs := arr(m, "errors"); len(errs) > 0 {
		var msg []string
		for _, e := range errs {
			if em, ok := e.(M); ok {
				msg = append(msg, str(em, "message"))
			}
		}
		return nil, fmt.Errorf("GraphQL: %s", strings.Join(msg, "; "))
	}
	return obj(m, "data"), nil
}

// uamStatuses maps incident_statuses (threat names) to unified alert statuses.
func (s *SentinelOne) uamStatuses() []string {
	conv := map[string]string{"unresolved": "NEW", "new": "NEW", "in_progress": "IN_PROGRESS", "resolved": "RESOLVED"}
	var out []string
	for _, w := range strings.Split(s.statuses(), ",") {
		if v, ok := conv[strings.ToLower(strings.TrimSpace(w))]; ok {
			out = append(out, v)
		}
	}
	return out
}

// uamScope limits unified alerts to site_ids (or account_ids), as the REST queries are; nil = all.
func (s *SentinelOne) uamScope(ctx context.Context) any {
	ids := func(v string) []string {
		var out []string
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	if l := ids(s.siteIDs(ctx)); len(l) > 0 {
		return M{"scopeIds": l, "scopeType": "SITE"}
	}
	if l := ids(s.cfg.AccountIDs); len(l) > 0 {
		return M{"scopeIds": l, "scopeType": "ACCOUNT"}
	}
	return nil
}

// listUnified returns open unified alerts. One whose externalId is a record in known (a legacy
// threat or STAR alert) is not listed again: that record gets its unified id and assignee instead.
func (s *SentinelOne) listUnified(ctx context.Context, known map[string]*Alert) ([]Alert, []string, error) {
	filters := []any{}
	if st := s.uamStatuses(); len(st) > 0 {
		filters = append(filters, M{"fieldId": "status", "stringIn": M{"values": st}})
	}
	return s.queryUnified(ctx, known, filters, s.cfg.limit(), true)
}

// queryUnified reads up to limit unified alerts matching filters; open says they are open ones.
func (s *SentinelOne) queryUnified(ctx context.Context, known map[string]*Alert, filters []any, limit int, open bool) ([]Alert, []string, error) {
	q := `query($first: Int, $after: String, $filters: [FilterInput!], $scope: ScopeSelectorInput) {
		alerts(first: $first, after: $after, filters: $filters, scope: $scope, sort: {by: "detectedAt", order: DESC}) {
			totalCount pageInfo { hasNextPage endCursor } edges { node { ` + uamFields + ` } } } }`
	var nodes []M
	var total int64
	after, more := "", false
	for page := 0; page < 50; page++ {
		vars := M{"first": min(limit, 200), "filters": filters, "scope": s.uamScope(ctx)}
		if after != "" {
			vars["after"] = after
		}
		d, err := s.gql(ctx, q, vars)
		if err != nil {
			return nil, nil, fmt.Errorf("unified alerts: %w", err)
		}
		al := obj(d, "alerts")
		if t, ok := num(al, "totalCount"); ok && page == 0 {
			total = t
		}
		for _, e := range arr(al, "edges") {
			if n := obj(e, "node"); n != nil {
				nodes = append(nodes, n)
			}
		}
		pi := obj(al, "pageInfo")
		after = str(pi, "endCursor")
		if pi["hasNextPage"] != true || after == "" {
			break
		}
		if len(nodes) >= limit {
			more = true
			break
		}
	}
	if len(nodes) > limit {
		nodes, more = nodes[:limit], true
	}
	var out []Alert
	var uuids []string
	if len(nodes) > 0 && open {
		s.sampleUAM.Store(str(nodes[0], "id"))
	}
	s.noteAssignees(nodes)
	for _, n := range nodes {
		if k := known[str(n, "externalId")]; k != nil {
			k.Extra["uam_id"] = str(n, "id")
			if who := first(str(obj(n, "assignee"), "fullName"), str(obj(n, "assignee"), "email")); who != "" {
				k.Extra["assigned_to"] = who
			}
			continue
		}
		a := s.mapUnified(n)
		if u, _ := a.Extra["agent_uuid"].(string); u != "" {
			uuids = append(uuids, u)
		}
		out = append(out, a)
	}
	if sites := s.agentSites(ctx, uuids); len(sites) > 0 {
		for i := range out {
			if u, _ := out[i].Extra["agent_uuid"].(string); u != "" {
				out[i].Site = sites[u]
			}
		}
	}
	var trunc []string
	if more {
		trunc = append(trunc, truncMsg("unified alerts", len(nodes), total, limit))
	}
	return out, trunc, nil
}

var uamSev = map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

func (s *SentinelOne) mapUnified(n M) Alert {
	sev, ok := uamSev[strings.ToUpper(str(n, "severity"))]
	if !ok {
		sev = 1
	}
	id := str(n, "id")
	prod := str(obj(n, "detectionSource"), "product")
	a := mkAlert(s.key, "uam-"+id, str(n, "name"), sev)
	a.ID = id
	a.Category = prod
	a.Score = strings.ToLower(str(n, "severity"))
	a.Status = str(n, "status")
	a.Mitigation = map[string]string{"MITIGATED": "mitigated", "UNMITIGATED": "not_mitigated", "BENIGN": "marked_as_benign"}[str(n, "result")]
	var as M
	if l := arr(n, "assets"); len(l) > 0 {
		as, _ = l[0].(M)
	}
	a.Host = str(as, "name")
	a.User = str(as, "lastLoggedInUser")
	a.FirstSeen = toISO(first(str(n, "firstSeenAt"), str(n, "detectedAt"), str(n, "createdAt")))
	a.LastSeen = first(toISO(str(n, "lastSeenAt")), a.FirstSeen)
	// the console's own per-alert link (the API's selfLink has this form)
	a.Link = s.c.link("", s.c.ui+"/incidents/unified-alerts?alertId="+url.QueryEscape(id), id)
	a.Extra["unified"] = "true"
	pr := obj(n, "process")
	asg := obj(n, "assignee")
	for k, v := range map[string]string{
		"product":         prod,
		"analyst_verdict": str(n, "analystVerdict"),
		"description":     str(n, "description"),
		"assigned_to":     first(str(asg, "fullName"), str(asg, "email")),
		"process":         str(obj(pr, "file"), "name"),
		"command_line":    str(pr, "cmdLine"),
		"file_path":       str(obj(pr, "file"), "path"),
		"sha1":            str(obj(pr, "file"), "sha1"),
		"os":              str(as, "osType"),
		"asset_category":  str(as, "category"),
		"agent_uuid":      str(as, "agentUuid"),
		"external_id":     str(n, "externalId"),
	} {
		if v != "" {
			a.Extra[k] = v
		}
	}
	a.Raw = n
	return a
}

// agentSites returns agent uuid -> site name, from a cache refreshed hourly; unknown agents are
// looked up with /agents in batches. Failures leave the site empty.
func (s *SentinelOne) agentSites(ctx context.Context, uuids []string) map[string]string {
	s.siteMu.Lock()
	defer s.siteMu.Unlock()
	if s.agentSite == nil || time.Since(s.agentSiteAt) > time.Hour {
		s.agentSite, s.agentSiteAt = map[string]string{}, time.Now()
	}
	var miss []string
	seen := map[string]bool{}
	for _, u := range uuids {
		if _, ok := s.agentSite[u]; !ok && !seen[u] {
			seen[u] = true
			miss = append(miss, u)
		}
	}
	for i := 0; i < len(miss); i += 50 {
		part := miss[i:min(i+50, len(miss))]
		m, err := s.c.getM(ctx, s1+"/agents", url.Values{"uuids": {strings.Join(part, ",")}, "limit": {"100"}})
		if err != nil {
			break
		}
		for _, x := range arr(m, "data") {
			if ag, ok := x.(M); ok {
				s.agentSite[str(ag, "uuid")] = str(ag, "siteName")
			}
		}
		for _, u := range part { // not found (decommissioned): do not ask again this hour
			if _, ok := s.agentSite[u]; !ok {
				s.agentSite[u] = ""
			}
		}
	}
	return s.agentSite
}

func isUnified(a Alert) bool { return strings.HasPrefix(a.UID, a.Source+":uam-") }

func (s *SentinelOne) detailUnified(ctx context.Context, a Alert) Detail {
	var d Detail
	if raw, ok := a.Raw.(M); ok {
		d.add("Alert", "object", "detail", raw)
	}
	q := `query($id: ID!) { alertNotes(alertId: $id) { data { id text createdAt } }
		alertHistory(alertId: $id, first: 100) { edges { node { createdAt eventType eventText } } }
		alert(id: $id) { rawData } }`
	m, err := s.gql(ctx, q, M{"id": a.ID})
	d.err("Notes and history", err)
	if raw, ok := obj(m, "alert")["rawData"].(M); ok {
		ocsfSections(&d, raw)
	}
	notes := []any{}
	for _, x := range arr(obj(m, "alertNotes"), "data") {
		n, _ := x.(M)
		notes = append(notes, M{"author": "", "time": toISO(str(n, "createdAt")), "text": str(n, "text")})
	}
	d.Sections = append(d.Sections, Section{Title: "Notes", Kind: "notes", Tab: "notes", Data: notes})
	var hist []any
	for _, e := range arr(obj(m, "alertHistory"), "edges") {
		n := obj(e, "node")
		hist = append(hist, M{"time": toISO(str(n, "createdAt")), "type": str(n, "eventType"), "description": str(n, "eventText")})
	}
	d.add("Alert history", "table", "timeline", hist)
	return d
}

// uamID is the unified alert id of a record: its own id, or the one found for a legacy record.
func uamID(a Alert) string {
	if isUnified(a) {
		return a.ID
	}
	id, _ := a.Extra["uam_id"].(string)
	return id
}

// Assignees lists the console users (id, full name), cached for ten minutes.
func (s *SentinelOne) Assignees(ctx context.Context) ([]Option, error) {
	s.siteMu.Lock()
	if s.users != nil && time.Since(s.usersAt) < 10*time.Minute {
		u := s.users
		s.siteMu.Unlock()
		return s.withSeen(u), nil
	}
	s.siteMu.Unlock()
	// every user the token can see: site_ids only limits the alert list, and account-level
	// analysts are not members of any site
	q := url.Values{}
	if s.cfg.AccountIDs != "" {
		q.Set("accountIds", s.cfg.AccountIDs)
	}
	q.Set("limit", "200")
	q.Set("sortBy", "fullName")
	items, _, _, err := s.paged(ctx, s1+"/users", q)
	if err != nil {
		return nil, fmt.Errorf("users: %w", err)
	}
	var out []Option
	for _, x := range items {
		if u, ok := x.(M); ok && str(u, "id") != "" {
			out = append(out, Option{ID: str(u, "id"), Text: strings.TrimSpace(first(str(u, "fullName"), str(u, "email")))})
		}
	}
	s.siteMu.Lock()
	s.users, s.usersAt = out, time.Now()
	s.siteMu.Unlock()
	return s.withSeen(out), nil
}

// noteAssignees remembers who alerts are assigned to. /users lists only the users in the token's
// own scope, so an account- or global-level analyst would otherwise never be offered.
func (s *SentinelOne) noteAssignees(nodes []M) {
	s.siteMu.Lock()
	defer s.siteMu.Unlock()
	for _, n := range nodes {
		a := obj(n, "assignee")
		id := str(a, "userId")
		if id == "" {
			continue
		}
		if s.seen == nil {
			s.seen = map[string]string{}
		}
		s.seen[id] = strings.TrimSpace(first(str(a, "fullName"), str(a, "email"), id))
	}
}

// withSeen adds the remembered assignees missing from list, keeping the list sorted by name.
func (s *SentinelOne) withSeen(list []Option) []Option {
	s.siteMu.Lock()
	defer s.siteMu.Unlock()
	have := map[string]bool{}
	for _, o := range list {
		have[o.ID] = true
	}
	out := append([]Option(nil), list...)
	added := false
	for id, name := range s.seen {
		if !have[id] {
			out, added = append(out, Option{ID: id, Text: name}), true
		}
	}
	if added {
		sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Text) < strings.ToLower(out[j].Text) })
	}
	return out
}

func idFilter(ids []string) M {
	return M{"or": []any{M{"and": []any{M{"fieldId": "id", "stringIn": M{"values": ids}}}}}}
}

// assignAction finds the id of the "assign user" action for these alerts. It is asked from the
// console instead of being hard-coded; a role without the permission gets no such action.
func (s *SentinelOne) assignAction(ctx context.Context, ids []string) (string, error) {
	q := `query($f: OrFilterSelectionInput) { alertAvailableActions(actionTypes: [ASSIGN_USER], filter: $f) {
		data { id isDisabled disabledReason types } } }`
	d, err := s.gql(ctx, q, M{"f": idFilter(ids)})
	if err != nil {
		return "", err
	}
	for _, x := range arr(obj(d, "alertAvailableActions"), "data") {
		a, _ := x.(M)
		for _, t := range arr(a, "types") {
			if t == "ASSIGN_USER" {
				if a["isDisabled"] == true {
					return "", fmt.Errorf("SentinelOne refused: %s", first(str(a, "disabledReason"), "action disabled"))
				}
				return str(a, "id"), nil
			}
		}
	}
	return "", fmt.Errorf("the API token's SentinelOne role cannot assign alerts (no assign action offered; a Viewer role has none)")
}

func (s *SentinelOne) Assign(ctx context.Context, items []Alert, userID string) []CloseResult {
	var out []CloseResult
	var ok []Alert
	var ids []string
	for _, a := range items {
		if id := uamID(a); id != "" {
			ok, ids = append(ok, a), append(ids, id)
		} else {
			out = append(out, CloseResult{UID: a.UID, Error: "this threat is not in SentinelOne unified alerts, so it has no assignee"})
		}
	}
	if len(ok) == 0 {
		return out
	}
	var val any // nil removes the assignee
	if userID != "" {
		for _, c := range userID {
			if c < '0' || c > '9' {
				return append(out, allFail(ok, fmt.Errorf("invalid user id"))...)
			}
		}
		val = json.Number(userID) // 19-digit id: keep every digit
	}
	act, err := s.assignAction(ctx, ids)
	if err != nil {
		return append(out, allFail(ok, err)...)
	}
	q := `mutation($f: OrFilterSelectionInput, $a: [TriggerActionInput!]) { alertTriggerActions(filter: $f, actions: $a) {
		__typename
		... on ActionsTriggered { actions { actionId success { id } failure { id errorMessage errorType } skip { id skipMessage skipType } } }
		... on TriggerActionsError { errors { errorMessage } }
		... on TriggerActionsScheduled { executionId } } }`
	d, err := s.gql(ctx, q, M{"f": idFilter(ids), "a": []any{M{"id": act, "payload": M{"assignUser": M{"value": val}}}}})
	if err != nil {
		return append(out, allFail(ok, err)...)
	}
	r := obj(d, "alertTriggerActions")
	switch str(r, "__typename") {
	case "TriggerActionsError":
		var msg []string
		for _, e := range arr(r, "errors") {
			msg = append(msg, str(e.(M), "errorMessage"))
		}
		return append(out, allFail(ok, fmt.Errorf("SentinelOne: %s", strings.Join(msg, "; ")))...)
	case "ActionsTriggered":
		for _, x := range arr(r, "actions") {
			if a, _ := x.(M); a != nil && truthy(a["failure"]) {
				return append(out, allFail(ok, fmt.Errorf("SentinelOne reported a failure: %s", failText(a["failure"])))...)
			}
		}
	}
	return append(out, allOK(ok)...)
}

// failText joins the messages of a triggered action's failure details.
func failText(v any) string {
	var msg []string
	n := map[string]int{}
	for _, x := range anyList(v) {
		if f, ok := x.(M); ok {
			m := first(str(f, "errorMessage"), str(f, "errorType"), "unknown error")
			if n[m] == 0 {
				msg = append(msg, m)
			}
			n[m]++
		}
	}
	if len(msg) == 0 {
		return fmt.Sprint(v)
	}
	for i, m := range msg {
		if n[m] > 1 {
			msg[i] = fmt.Sprintf("%s (%d alerts)", m, n[m])
		}
	}
	return strings.Join(msg, "; ")
}

func anyList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

// truthy: a non-empty list, a non-zero number or true.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case []any:
		return len(x) > 0
	case string:
		return x != "" && x != "0"
	}
	return true
}

// triggerAction runs one unified alert action on the given unified alert ids.
func (s *SentinelOne) triggerAction(ctx context.Context, ids []string, action string, payload M) error {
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
		return err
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
		return fmt.Errorf("SentinelOne: %s", strings.Join(msg, "; "))
	case "ActionsTriggered":
		for _, x := range arr(r, "actions") {
			if a, _ := x.(M); a != nil && truthy(a["failure"]) {
				return fmt.Errorf("SentinelOne reported a failure: %s", failText(a["failure"]))
			}
		}
	}
	return nil
}

// uamNote adds the same note to unified alerts.
func (s *SentinelOne) uamNote(ctx context.Context, items []Alert, text string) error {
	ids := make([]string, 0, len(items))
	for _, a := range items {
		ids = append(ids, uamID(a))
	}
	return s.triggerAction(ctx, ids, "S1/alert/addNote", M{"note": M{"value": text}})
}

// AddNote writes a note to SentinelOne: through unified alerts when the record has one (that works
// with a Viewer role too), else to the threat's notes.
func (s *SentinelOne) AddNote(ctx context.Context, items []Alert, text string) []CloseResult {
	var uam, legacy []Alert
	for _, a := range items {
		if uamID(a) != "" {
			uam = append(uam, a)
		} else {
			legacy = append(legacy, a)
		}
	}
	var out []CloseResult
	if len(uam) > 0 {
		if err := s.uamNote(ctx, uam, text); err != nil {
			out = append(out, allFail(uam, err)...)
		} else {
			out = append(out, allOK(uam)...)
		}
	}
	var threats, stars []Alert
	for _, a := range legacy {
		if isStar(a) {
			stars = append(stars, a)
		} else {
			threats = append(threats, a)
		}
	}
	if len(stars) > 0 {
		out = append(out, allFail(stars, fmt.Errorf("SentinelOne does not take notes on legacy STAR alerts"))...)
	}
	if len(threats) > 0 {
		ids := make([]string, 0, len(threats))
		for _, a := range threats {
			ids = append(ids, a.ID)
		}
		if _, err := s.c.do(ctx, "POST", s1+"/threats/notes", nil, M{"filter": M{"ids": ids}, "data": M{"text": text}}, nil); err != nil {
			out = append(out, allFail(threats, err)...)
		} else {
			out = append(out, allOK(threats)...)
		}
	}
	return out
}

// Perms reports the token's role and which unified alert actions SentinelOne offers it, asked for
// one open unified alert (actions are the same for every alert of a role).
func (s *SentinelOne) Perms(ctx context.Context) Perms {
	p := Perms{Checked: time.Now().UTC().Format(time.RFC3339)}
	m, err := s.c.getM(ctx, s1+"/user", nil)
	if err != nil {
		p.Error = "user: " + err.Error()
		return p
	}
	roles := map[string][]string{}
	var order, roleIDs []string
	for _, x := range arr(obj(m, "data"), "scopeRoles") {
		r, _ := x.(M)
		if id := str(r, "roleId"); id != "" {
			roleIDs = append(roleIDs, id)
		}
		name := first(str(r, "roleName"), "?")
		if _, ok := roles[name]; !ok {
			order = append(order, name)
		}
		roles[name] = append(roles[name], first(str(r, "name"), str(r, "accountName"), str(r, "id")))
	}
	var parts []string
	for _, n := range order {
		parts = append(parts, n+" ("+strings.Join(roles[n], ", ")+")")
	}
	p.Role = first(strings.Join(parts, "; "), str(obj(m, "data"), "scope"))
	id, _ := s.sampleUAM.Load().(string)
	if id == "" {
		p.Error = "no open unified alert to check actions against"
		return p
	}
	d, err := s.gql(ctx, `query($f: OrFilterSelectionInput) { alertAvailableActions(filter: $f) { data { id isDisabled disabledReason types } } }`,
		M{"f": idFilter([]string{id})})
	if err != nil {
		p.Error = "actions: " + err.Error()
		return p
	}
	got := map[string]M{}
	for _, x := range arr(obj(d, "alertAvailableActions"), "data") {
		a, _ := x.(M)
		got[str(a, "id")] = a
		for _, t := range arr(a, "types") {
			if t == "ASSIGN_USER" {
				got["assign"] = a
			}
		}
	}
	check := func(id, name string, keys ...string) Perm {
		for _, k := range keys {
			a := got[k]
			if a == nil {
				return Perm{ID: id, Name: name, Why: "not offered to this role"}
			}
			if a["isDisabled"] == true {
				return Perm{ID: id, Name: name, Why: first(str(a, "disabledReason"), "disabled")}
			}
		}
		return Perm{ID: id, Name: name, OK: true}
	}
	p.Items = []Perm{
		{ID: "read", Name: "Read alerts", OK: true},
		check("note", "Add notes", "S1/alert/addNote"),
		check("assign", "Assign", "assign"),
		check("claim", "Set In progress (take)", "S1/alert/statusUpdate"),
		check("status", "Change status", "S1/alert/statusUpdate"),
		check("close", "Close (verdict + resolve)", "S1/alert/statusUpdate", "S1/alert/analystVerdictUpdate"),
		s.rolePerm(ctx, roleIDs, "fetch", "Fetch threat file", "Endpoint Threats", "Fetch Threat File"),
	}
	return p
}

// rolePerm reads one permission from the token's roles (RBAC), for actions that are not unified
// alert actions. Any role that grants it is enough.
func (s *SentinelOne) rolePerm(ctx context.Context, roleIDs []string, id, name, page, title string) Perm {
	why := "not granted to this role"
	seen := map[string]bool{}
	for _, rid := range roleIDs {
		if seen[rid] {
			continue
		}
		seen[rid] = true
		m, err := s.c.getM(ctx, s1+"/rbac/role/"+url.PathEscape(rid), nil)
		if err != nil {
			why = "role check failed: " + err.Error()
			continue
		}
		// the role's pages (sections) are a list of {name, permissions: [{title, value}]}
		var pages []any
		for _, v := range obj(m, "data") {
			if l, ok := v.([]any); ok {
				pages = append(pages, l...)
			}
		}
		for _, pg := range pages {
			pm, _ := pg.(M)
			if pm == nil || !strings.EqualFold(str(pm, "name"), page) {
				continue
			}
			for _, x := range arr(pm, "permissions") {
				if xm, ok := x.(M); ok && strings.EqualFold(str(xm, "title"), title) && xm["value"] == true {
					return Perm{ID: id, Name: name, OK: true}
				}
			}
		}
	}
	return Perm{ID: id, Name: name, Why: why}
}
