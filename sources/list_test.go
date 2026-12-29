package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func tok() (string, error) { return "t", nil }

func newS1(t *testing.T, h http.HandlerFunc, cfg Config) *SentinelOne {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	cfg.URL = srv.URL
	src, err := New("sentinelone", cfg, tok)
	if err != nil {
		t.Fatal(err)
	}
	return src.(*SentinelOne)
}

func star(id, status string) M {
	return M{"alertInfo": M{"alertId": id, "incidentStatus": status}, "ruleInfo": M{"name": "rule " + id, "severity": "High"}}
}

func page(w http.ResponseWriter, data []any, next string, total int) {
	if data == nil {
		data = []any{}
	}
	json.NewEncoder(w).Encode(M{"data": data, "pagination": M{"nextCursor": next, "totalItems": total}})
}

// STAR: the status filter goes to the API; on HTTP 400 the next simpler query is used and remembered.
func TestSTARFilterFallback(t *testing.T) {
	var seen []string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case s1 + "/threats":
			page(w, nil, "", 0)
		case s1 + "/cloud-detection/alerts":
			seen = append(seen, q.Encode())
			if q.Get("sortBy") != "" {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"errors":[{"title":"Validation Error","detail":"sortBy"}]}`)
				return
			}
			if q.Get("incidentStatus") != "UNRESOLVED,IN_PROGRESS" {
				t.Errorf("status filter not sent: %q", q.Encode())
			}
			page(w, []any{star("1", "UNRESOLVED"), star("2", "IN_PROGRESS")}, "", 2)
		}
	}, Config{IncludeStar: true})

	res, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Alerts) != 2 || len(res.Truncated) != 0 {
		t.Fatalf("got %d alerts, truncated %v", len(res.Alerts), res.Truncated)
	}
	if len(seen) != 2 {
		t.Fatalf("want 2 STAR queries (sorted, then filter only), got %d", len(seen))
	}
	if _, err := s.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("the working mode should be remembered; queries: %d", len(seen))
	}
}

// When no server filter is accepted, resolved alerts are dropped here and a hit limit is reported
// as "open ones may be missing".
func TestSTARPlainTruncated(t *testing.T) {
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case s1 + "/threats":
			page(w, nil, "", 0)
		case s1 + "/cloud-detection/alerts":
			if q.Get("incidentStatus") != "" {
				w.WriteHeader(400)
				return
			}
			page(w, []any{star("1", "RESOLVED"), star("2", "UNRESOLVED")}, "more", 900)
		}
	}, Config{IncludeStar: true, Limit: 2})

	res, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Alerts) != 1 || res.Alerts[0].ID != "2" {
		t.Fatalf("want only the open STAR alert, got %+v", res.Alerts)
	}
	if len(res.Truncated) != 1 || !strings.Contains(res.Truncated[0], "may be missing") {
		t.Fatalf("truncated = %v", res.Truncated)
	}
}

func TestS1ThreatsTruncated(t *testing.T) {
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		th := func(id string) M { return M{"id": id, "threatInfo": M{"threatName": "x"}} }
		if r.URL.Query().Get("cursor") == "" {
			page(w, []any{th("1"), th("2")}, "c2", 812)
		} else {
			page(w, []any{th("3"), th("4")}, "c3", 812)
		}
	}, Config{Limit: 3})

	res, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Alerts) != 3 {
		t.Fatalf("want 3 (limit), got %d", len(res.Alerts))
	}
	if len(res.Truncated) != 1 || !strings.Contains(res.Truncated[0], "showing 3 of 812") {
		t.Fatalf("truncated = %v", res.Truncated)
	}
}

// Threats carry mitigation state and site name; STAR alerts carry only a siteId, resolved via /sites
// (loaded once and cached), with the id shown when the site is unknown.
func TestS1MitigationAndSite(t *testing.T) {
	siteCalls := 0
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case s1 + "/threats":
			page(w, []any{M{"id": "t1", "threatInfo": M{"threatName": "x", "mitigationStatus": "not_mitigated", "confidenceLevel": "malicious", "incidentStatus": "unresolved"},
				"agentDetectionInfo": M{"siteName": "Acme"}}}, "", 1)
		case s1 + "/cloud-detection/alerts":
			a, b := star("1", "UNRESOLVED"), star("2", "UNRESOLVED")
			a["agentDetectionInfo"] = M{"siteId": "11"}
			b["agentDetectionInfo"] = M{"siteId": "99"}
			page(w, []any{a, b}, "", 2)
		case s1 + "/sites":
			siteCalls++
			json.NewEncoder(w).Encode(M{"data": M{"sites": []any{M{"id": "11", "name": "Örnek"}}}})
		}
	}, Config{IncludeStar: true})
	for range 2 {
		res, err := s.List(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][2]string{}
		for _, a := range res.Alerts {
			Normalize(&a)
			got[a.ID] = [2]string{a.Mitigation, a.Site}
		}
		want := map[string][2]string{"t1": {"Not mitigated", "Acme"}, "1": {"", "Örnek"}, "2": {"", "site 99"}}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: got %q want %q", k, got[k], v)
			}
		}
	}
	if siteCalls != 1 {
		t.Errorf("sites loaded %d times, want 1 (cached)", siteCalls)
	}
}

// Unified alerts: listed with status filter, deduplicated against threats by externalId, site from
// /agents.
func TestS1Unified(t *testing.T) {
	var gotFilter string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case s1 + "/threats":
			page(w, []any{M{"id": "111", "threatInfo": M{"threatName": "edr one", "incidentStatus": "unresolved"}}}, "", 1)
		case s1 + "/unifiedalerts/graphql":
			var body struct {
				Variables M `json:"variables"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			b, _ := json.Marshal(body.Variables["filters"])
			gotFilter = string(b)
			node := func(id, ext, prod, res string) M {
				return M{"node": M{"id": id, "externalId": ext, "name": "n " + id, "severity": "MEDIUM", "status": "NEW", "result": res,
					"detectionSource": M{"product": prod}, "assets": []any{M{"name": "PC1", "agentUuid": "u1", "lastLoggedInUser": "bob"}},
					"assignee": M{"fullName": "Ayşe"}}}
			}
			json.NewEncoder(w).Encode(M{"data": M{"alerts": M{"totalCount": 2, "pageInfo": M{"hasNextPage": false},
				"edges": []any{node("a1", "999", "Anomaly Detection", ""), node("a2", "111", "EDR", "MITIGATED")}}}})
		case s1 + "/agents":
			if r.URL.Query().Get("uuids") != "u1" {
				t.Errorf("agents query %q", r.URL.RawQuery)
			}
			page(w, []any{M{"uuid": "u1", "siteName": "Acme"}}, "", 1)
		}
	}, Config{})
	res, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotFilter, `"NEW","IN_PROGRESS"`) {
		t.Errorf("status filter %s", gotFilter)
	}
	if len(res.Alerts) != 2 {
		t.Fatalf("want threat + 1 unified (EDR duplicate dropped), got %d", len(res.Alerts))
	}
	u := res.Alerts[1]
	Normalize(&u)
	if u.UID != "sentinelone:uam-a1" || u.Category != "Anomaly detection" || u.Host != "PC1" || u.Site != "Acme" ||
		u.Status != "New" || u.SevRank != 2 || u.Extra["assigned_to"] != "Ayşe" || u.Mitigation != "" {
		t.Fatalf("mapped %+v", u)
	}
}

// Unified alert status changes: per-alert results, close = verdict + note + resolve, a failed
// step stops only the alerts that failed it.
func TestS1UAMStatus(t *testing.T) {
	var bodies []string
	fail := map[string]string{} // action -> alert id that fails it
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		bodies = append(bodies, body)
		var req struct {
			Variables struct {
				F M   `json:"f"`
				A []M `json:"a"`
			} `json:"variables"`
		}
		json.Unmarshal(b, &req)
		act := str(req.Variables.A[0], "id")
		var ok, bad []any
		ids := arr(obj(arr(arr(req.Variables.F, "or")[0].(M), "and")[0].(M), "stringIn"), "values")
		for _, id := range ids {
			if fail[act] == id {
				bad = append(bad, M{"id": id, "errorMessage": "nope", "errorType": "SERVICE_ERROR"})
			} else {
				ok = append(ok, M{"id": id})
			}
		}
		json.NewEncoder(w).Encode(M{"data": M{"alertTriggerActions": M{"__typename": "ActionsTriggered",
			"actions": []any{M{"actionId": act, "success": ok, "failure": bad, "skip": []any{}}}}}})
	}, Config{})
	a1 := Alert{UID: "sentinelone:uam-a1", Source: "sentinelone", ID: "a1", Extra: M{"unified": "true"}}
	a2 := Alert{UID: "sentinelone:uam-a2", Source: "sentinelone", ID: "a2", Extra: M{"unified": "true"}}

	r := s.SetStatus(context.Background(), []Alert{a1, a2}, "in_progress")
	if len(r) != 2 || !r[0].OK || !r[1].OK || !strings.Contains(bodies[0], `"status":{"value":"IN_PROGRESS"}`) {
		t.Fatalf("status %+v %v", r, bodies)
	}
	if r := s.SetStatus(context.Background(), []Alert{a1}, "closed"); r[0].OK {
		t.Fatalf("unknown status accepted")
	}
	if r := s.SetStatus(context.Background(), []Alert{{UID: "sentinelone:t1", ID: "t1", Extra: M{"analyst_verdict": "undefined"}}}, "resolved"); r[0].OK || !strings.Contains(r[0].Error, "Close") {
		t.Fatalf("threat resolved without verdict: %+v", r)
	}

	bodies, fail["S1/alert/analystVerdictUpdate"] = nil, "a2"
	r = s.Close(context.Background(), []Alert{a1, a2}, CloseReq{Verdict: "false_positive", Note: "fp"})
	res := map[string]CloseResult{}
	for _, x := range r {
		res[x.UID] = x
	}
	if !res[a1.UID].OK || res[a2.UID].OK || !strings.Contains(res[a2.UID].Error, "verdict: SentinelOne: nope") {
		t.Fatalf("close %+v", r)
	}
	if len(bodies) != 3 || !strings.Contains(bodies[0], "FALSE_POSITIVE_UNDEFINED") || !strings.Contains(bodies[1], `"note":{"value":"fp"}`) ||
		!strings.Contains(bodies[2], "RESOLVED") || strings.Contains(bodies[2], `"a2"`) {
		t.Fatalf("close steps %v", bodies)
	}

	// a detailed verdict; a legacy threat that is also a unified alert goes through the unified alert
	bodies, fail = nil, map[string]string{}
	t1 := Alert{UID: "sentinelone:t1", Source: "sentinelone", ID: "t1", Extra: M{"uam_id": "x1"}}
	r = s.Close(context.Background(), []Alert{t1}, CloseReq{Verdict: "TRUE_POSITIVE_MALWARE"})
	if len(r) != 1 || !r[0].OK || len(bodies) != 2 || !strings.Contains(bodies[0], `"TRUE_POSITIVE_MALWARE"`) || !strings.Contains(bodies[0], `"x1"`) {
		t.Fatalf("detailed verdict %+v %v", r, bodies)
	}
	for in, want := range map[string]string{"TRUE_POSITIVE_BENIGN": "true_positive", "TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS": "suspicious",
		"FALSE_POSITIVE_USER_ERROR": "false_positive", "UNDEFINED": "undefined", "false_positive": "false_positive", "suspicious": "suspicious"} {
		if got := legacyVerdict(in); got != want {
			t.Errorf("legacyVerdict(%s) = %s, want %s", in, got, want)
		}
	}

	bodies, fail = nil, map[string]string{"S1/alert/statusUpdate": "a1"}
	c := s.Claim(context.Background(), []Alert{a1, a2}, ClaimReq{Analyst: "x"})
	if len(c) != 2 || !c[0].OK || !strings.Contains(c[0].Warning, "status not changed") || !c[1].OK || c[1].Warning != "" {
		t.Fatalf("claim %+v", c)
	}
}

func TestS1Assign(t *testing.T) {
	var offer bool
	var mutation string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		switch {
		case strings.Contains(body, "alertAvailableActions"):
			data := []any{M{"id": "S1/alert/statusUpdate", "types": []any{"ALERT", "STATUS_UPDATE"}}}
			if offer {
				data = append(data, M{"id": "S1/alert/assignX", "types": []any{"ALERT", "ASSIGN_USER"}})
			}
			json.NewEncoder(w).Encode(M{"data": M{"alertAvailableActions": M{"data": data}}})
		case strings.Contains(body, "alertTriggerActions"):
			mutation = body
			json.NewEncoder(w).Encode(M{"data": M{"alertTriggerActions": M{"__typename": "ActionsTriggered", "actions": []any{M{"actionId": "x", "failure": []any{}}}}}})
		}
	}, Config{})
	u := Alert{UID: "sentinelone:uam-a1", Source: "sentinelone", ID: "a1", Extra: M{}}
	legacy := Alert{UID: "sentinelone:t9", Source: "sentinelone", ID: "t9", Extra: M{}}
	r := s.Assign(context.Background(), []Alert{u, legacy}, "1000000000000000001")
	if len(r) != 2 || r[0].OK || !strings.Contains(r[0].Error, "not in SentinelOne unified") || r[1].OK || !strings.Contains(r[1].Error, "Viewer") {
		t.Fatalf("without permission: %+v", r)
	}
	offer = true
	if r := s.Assign(context.Background(), []Alert{u}, "1000000000000000001"); len(r) != 1 || !r[0].OK {
		t.Fatalf("assign: %+v", r)
	}
	if !strings.Contains(mutation, `"id":"S1/alert/assignX"`) || !strings.Contains(mutation, `"assignUser":{"value":1000000000000000001}`) {
		t.Fatalf("mutation body %s", mutation)
	}
	if r := s.Assign(context.Background(), []Alert{u}, ""); !r[0].OK || !strings.Contains(mutation, `"assignUser":{"value":null}`) {
		t.Fatalf("unassign: %+v %s", r, mutation)
	}
}

// Notes go through unified alerts when possible; perms report the role and the offered actions.
func TestS1NotesAndPerms(t *testing.T) {
	var bodies []string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		switch {
		case r.URL.Path == s1+"/user":
			json.NewEncoder(w).Encode(M{"data": M{"scopeRoles": []any{M{"roleName": "Viewer", "name": "Acme"}, M{"roleName": "Viewer", "name": "Örnek"}}}})
		case strings.Contains(body, "alertAvailableActions"):
			json.NewEncoder(w).Encode(M{"data": M{"alertAvailableActions": M{"data": []any{
				M{"id": "S1/alert/addNote", "types": []any{"ALERT", "ADD_NOTE"}},
				M{"id": "S1/alert/statusUpdate", "isDisabled": true, "disabledReason": "Current role does not have permissions for this action", "types": []any{"STATUS_UPDATE"}},
			}}}})
		case r.URL.Path == s1+"/threats/notes":
			w.WriteHeader(403)
			fmt.Fprint(w, `{"errors":[{"title":"Forbidden"}]}`)
		default:
			bodies = append(bodies, body)
			json.NewEncoder(w).Encode(M{"data": M{"alertTriggerActions": M{"__typename": "ActionsTriggered", "actions": []any{}}}})
		}
	}, Config{})
	u := Alert{UID: "sentinelone:uam-a1", Source: "sentinelone", ID: "a1", Extra: M{}}
	th := Alert{UID: "sentinelone:t1", Source: "sentinelone", ID: "t1", Extra: M{"uam_id": "a2"}}
	old := Alert{UID: "sentinelone:t2", Source: "sentinelone", ID: "t2", Extra: M{}}
	r := s.AddNote(context.Background(), []Alert{u, th, old}, "hello")
	if len(r) != 3 || !r[0].OK || !r[1].OK || r[2].OK {
		t.Fatalf("notes %+v", r)
	}
	if len(bodies) != 1 || !strings.Contains(bodies[0], `"S1/alert/addNote"`) || !strings.Contains(bodies[0], `"values":["a1","a2"]`) || !strings.Contains(bodies[0], `"note":{"value":"hello"}`) {
		t.Fatalf("note mutation %v", bodies)
	}
	if p := s.Perms(context.Background()); p.Error == "" {
		t.Fatal("perms without a sample alert should report it")
	}
	s.sampleUAM.Store("a1")
	p := s.Perms(context.Background())
	got := map[string]bool{}
	for _, it := range p.Items {
		got[it.ID] = it.OK
	}
	if p.Role != "Viewer (Acme, Örnek)" || !got["note"] || got["assign"] || got["claim"] || got["close"] {
		t.Fatalf("perms %+v", p)
	}
}

// Storyline events: the Data Lake query is sent as Bearer with both storyline ids, polled until
// done, deleted afterwards, and shown with the console's column names in order.
func TestS1StorylineEvents(t *testing.T) {
	var auth, pq string
	var polls, deletes int
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == s1+"/unifiedalerts/graphql":
			json.NewEncoder(w).Encode(M{"data": M{"alert": M{"rawData": M{"process": M{"xattributes": M{"storyline_id": "PROC1"}}}}}})
		case r.URL.Path == sdlPath && r.Method == "POST":
			auth = r.Header.Get("Authorization")
			var b M
			json.NewDecoder(r.Body).Decode(&b)
			pq = str(obj(b, "pq"), "query")
			json.NewEncoder(w).Encode(M{"id": "q1", "stepsCompleted": 1, "stepsTotal": 2})
		case r.URL.Path == sdlPath+"/q1" && r.Method == "GET":
			polls++
			json.NewEncoder(w).Encode(M{"id": "q1", "stepsCompleted": 2, "stepsTotal": 2, "data": M{
				"columns": []any{M{"name": "event.time"}, M{"name": "event.type"}, M{"name": "src.process.name"}},
				"values":  []any{[]any{1797097004485.0, "Process Creation", "cmd.exe"}}}})
		case r.URL.Path == sdlPath+"/q1" && r.Method == "DELETE":
			deletes++
			w.WriteHeader(204)
		}
	}, Config{})
	a := Alert{UID: "sentinelone:uam-a1", Source: "sentinelone", ID: "a1", FirstSeen: "2026-12-12T17:00:00Z", LastSeen: "2026-12-12T17:10:00Z",
		Extra: M{}, Raw: M{"storylineId": "CORR1"}}
	d := s.Events(context.Background(), a)
	if len(d.Errors) > 0 {
		t.Fatal(d.Errors)
	}
	if auth != "Bearer "+"t0k" && !strings.HasPrefix(auth, "Bearer ") {
		t.Errorf("auth header %q", auth)
	}
	if !strings.Contains(pq, `src.process.storyline.id in ("CORR1","PROC1")`) || polls != 1 || deletes != 1 {
		t.Fatalf("pq=%q polls=%d deletes=%d", pq, polls, deletes)
	}
	var tbl *Section
	for i := range d.Sections {
		if d.Sections[i].Kind == "table" {
			tbl = &d.Sections[i]
		}
	}
	if tbl == nil || tbl.Cols[0] != "time" {
		t.Fatalf("sections %+v", d.Sections)
	}
	row := tbl.Data.([]any)[0].(M)
	if row["time"] != "2026-12-12T17:36:44Z" || row["process"] != "cmd.exe" || row["type"] != "Process Creation" {
		t.Fatalf("row %v", row)
	}
}

// A static detection's storyline has no events: the storylines that touched the file are used.
func TestS1StorylineFallbackBySHA1(t *testing.T) {
	var queries []string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sdlPath || r.Method != "POST" {
			return
		}
		var b M
		json.NewDecoder(r.Body).Decode(&b)
		q := str(obj(b, "pq"), "query")
		queries = append(queries, q)
		data := M{"columns": []any{M{"name": "event.type"}}, "values": []any{}}
		switch {
		case strings.Contains(q, "group n=count()"):
			data = M{"columns": []any{M{"name": "src.process.storyline.id"}, M{"name": "n"}}, "values": []any{[]any{"WRITER1", 4.0}}}
		case strings.Contains(q, `"WRITER1"`):
			data = M{"columns": []any{M{"name": "event.type"}}, "values": []any{[]any{"File Rename"}}}
		}
		json.NewEncoder(w).Encode(M{"id": "", "stepsCompleted": 1, "stepsTotal": 1, "data": data})
	}, Config{})
	sha := "0123456789abcdef0123456789abcdef01234567"
	a := Alert{UID: "sentinelone:t1", Source: "sentinelone", ID: "t1", Host: "pc1", FirstSeen: "2026-01-05T09:00:00Z", LastSeen: "2026-01-05T09:00:00Z",
		Extra: M{"sha1": sha}, Raw: M{"threatInfo": M{"storyline": "THREAT1"}}}
	d := s.Events(context.Background(), a)
	if len(queries) != 3 || !strings.Contains(queries[1], `endpoint.name = "pc1"`) || !strings.Contains(queries[1], sha) {
		t.Fatalf("queries %q", queries)
	}
	if len(d.Sections) != 2 || !strings.Contains(d.Sections[0].Data.(string), "pre-execution") || len(d.Sections[1].Data.([]any)) != 1 {
		t.Fatalf("sections %+v", d.Sections)
	}
	// a host name that would break out of the query string is not used
	a.Host = `pc1" or true or "`
	queries = nil
	s.Events(context.Background(), a)
	if len(queries) != 1 {
		t.Fatalf("unsafe host was queried: %q", queries)
	}
}

// Mitigation: only threats, one action path per id, note added after the action.
func TestS1Mitigate(t *testing.T) {
	var paths []string
	var affectedN = 1
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		paths = append(paths, r.URL.Path+" "+string(b))
		json.NewEncoder(w).Encode(M{"data": M{"affected": affectedN}})
	}, Config{})
	th := Alert{UID: "sentinelone:t1", Source: "sentinelone", ID: "t1", Extra: M{}}
	uam := Alert{UID: "sentinelone:uam-a1", Source: "sentinelone", ID: "a1", Extra: M{}}
	if len(s.MitigationActions(uam)) != 0 || len(s.MitigationActions(th)) != 4 {
		t.Fatal("actions offered wrongly")
	}
	if _, err := s.Mitigate(context.Background(), uam, "kill", "x"); err == nil {
		t.Fatal("unified alert mitigated")
	}
	if _, err := s.Mitigate(context.Background(), th, "rollback", "x"); err == nil {
		t.Fatal("rollback accepted")
	}
	if w, err := s.Mitigate(context.Background(), th, "unquarantine", "why"); err != nil || w != "" {
		t.Fatalf("mitigate: %v %q", err, w)
	}
	if len(paths) != 2 || !strings.HasPrefix(paths[0], s1+"/threats/mitigate/un-quarantine ") || !strings.Contains(paths[0], `"ids":["t1"]`) ||
		!strings.HasPrefix(paths[1], s1+"/threats/notes ") {
		t.Fatalf("calls %v", paths)
	}
	affectedN, paths = 0, nil
	if _, err := s.Mitigate(context.Background(), th, "kill", "why"); err == nil || len(paths) != 1 {
		t.Fatalf("0 affected must fail without a note: %v %v", err, paths)
	}
}

// With several site_ids each site is listed on its own (limit per site); a truncated site is
// reported in IncompleteSites and its messages are prefixed with the site name.
func TestS1PerSite(t *testing.T) {
	var asked []string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case s1 + "/sites":
			json.NewEncoder(w).Encode(M{"data": M{"sites": []any{M{"id": "1", "name": "Acme"}, M{"id": "2", "name": "Simlab"}}}})
		case s1 + "/threats":
			site := r.URL.Query().Get("siteIds")
			asked = append(asked, site)
			if site == "2" {
				page(w, []any{M{"id": "p1", "threatInfo": M{"threatName": "bas"}, "agentDetectionInfo": M{"siteName": "Simlab"}}}, "next", 999999)
			} else {
				page(w, []any{M{"id": "b1", "threatInfo": M{"threatName": "real"}, "agentDetectionInfo": M{"siteName": "Acme"}}}, "", 1)
			}
		}
	}, Config{SiteIDs: "1,2", Limit: 1, UnifiedAlerts: new(bool)})
	res, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(asked, ",") != "1,2" || len(res.Alerts) != 2 {
		t.Fatalf("asked %v, got %d alerts", asked, len(res.Alerts))
	}
	if strings.Join(res.Sites, ",") != "Acme,Simlab" || strings.Join(res.IncompleteSites, ",") != "Simlab" || len(res.Truncated) != 1 || !strings.HasPrefix(res.Truncated[0], "Simlab: ") {
		t.Fatalf("incomplete %v truncated %v", res.IncompleteSites, res.Truncated)
	}
}

// auto_close: only records of the configured sites, threats through filter calls, unified alerts
// step by step; a failed verdict keeps that alert open.
func TestS1AutoClose(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// open records of the Simlab site: created 0, 10, 20 and 30 minutes after base
	open := []time.Time{base, base.Add(10 * time.Minute), base.Add(20 * time.Minute), base.Add(30 * time.Minute)}
	uamOpen := append([]time.Time{}, open...)
	count := func(l []time.Time, to time.Time) (n int) {
		for _, x := range l {
			if x.Before(to) {
				n++
			}
		}
		return
	}
	before := func(to time.Time) int { return count(open, to) }
	var calls []string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == s1+"/sites":
			json.NewEncoder(w).Encode(M{"data": M{"sites": []any{M{"id": "9", "name": "Simlab"}, M{"id": "1", "name": "Acme"}}}})
		case r.URL.Path == s1+"/threats" && r.Method == "GET":
			if r.URL.Query().Get("siteIds") != "9" {
				t.Errorf("threat count outside Simlab: %s", r.URL.RawQuery)
			}
			if r.URL.Query().Get("sortOrder") == "asc" {
				page(w, []any{M{"id": "t", "threatInfo": M{"createdAt": base.Format(time.RFC3339)}}}, "", 4)
				return
			}
			to, _ := time.Parse(time.RFC3339, r.URL.Query().Get("createdAt__lt"))
			json.NewEncoder(w).Encode(M{"data": []any{}, "pagination": M{"totalItems": before(to)}})
		case r.URL.Path == s1+"/unifiedalerts/graphql":
			var req struct {
				Query     string `json:"query"`
				Variables M      `json:"variables"`
			}
			json.Unmarshal(b, &req)
			if ids := arr(obj(req.Variables, "s"), "scopeIds"); len(ids) != 1 || ids[0] != "9" {
				t.Errorf("unified alerts outside Simlab: %s", b)
			}
			switch {
			case strings.Contains(req.Query, "mutation"):
				calls = append(calls, "uam "+string(b))
				var to time.Time
				for _, f := range arr(arr(obj(req.Variables, "f"), "or")[0].(M), "and") {
					if e, ok := num(obj(f.(M), "dateTimeRange"), "end"); ok {
						to = time.UnixMilli(e)
					}
				}
				var left []time.Time
				for _, x := range uamOpen {
					if !x.Before(to) {
						left = append(left, x)
					}
				}
				uamOpen = left
				var acts []any
				for _, a := range arr(req.Variables, "a") {
					acts = append(acts, M{"actionId": str(a.(M), "id"), "success": []any{M{"id": "u1"}, M{"id": "u2"}}, "failure": []any{}, "skip": []any{}})
				}
				json.NewEncoder(w).Encode(M{"data": M{"alertTriggerActions": M{"__typename": "ActionsTriggered", "actions": acts}}})
			case strings.Contains(req.Query, "sort"):
				json.NewEncoder(w).Encode(M{"data": M{"alerts": M{"edges": []any{M{"node": M{"detectedAt": base.Format(time.RFC3339)}}}}}})
			default:
				var to time.Time
				for _, f := range arr(req.Variables, "f") {
					if e, ok := num(obj(f.(M), "dateTimeRange"), "end"); ok {
						to = time.UnixMilli(e)
					}
				}
				json.NewEncoder(w).Encode(M{"data": M{"alerts": M{"totalCount": count(uamOpen, to)}}})
			}
		default:
			calls = append(calls, r.URL.Path+" "+string(b))
			json.NewEncoder(w).Encode(M{"data": M{"affected": 2}})
		}
	}, Config{AutoClose: &AutoCloseConfig{Sites: []string{"SIMLAB"}, Batch: 2}})
	at := func(m int) string { return base.Add(time.Duration(m) * time.Minute).Format(time.RFC3339) }
	t1 := Alert{UID: "sentinelone:t1", Source: "sentinelone", ID: "t1", Site: "Simlab", Status: "unresolved", FirstSeen: at(0)}
	t3 := Alert{UID: "sentinelone:t3", Source: "sentinelone", ID: "t3", Site: "Simlab", Status: "unresolved", FirstSeen: at(30)}
	tb := Alert{UID: "sentinelone:tb", Source: "sentinelone", ID: "tb", Site: "Acme", Status: "unresolved", FirstSeen: at(0)}
	u1 := Alert{UID: "sentinelone:uam-u1", Source: "sentinelone", ID: "u1", Site: "Simlab", FirstSeen: at(10)}
	listed := []Alert{t1, t3, tb, u1}
	// batch 2, pass 1: the two oldest unified alerts only; threats wait while unified alerts are open
	run := s.AutoClose(context.Background(), listed)
	if run.Count != 2 || run.Failed != 0 || len(run.Errors) != 0 || strings.Join(run.Closed, ",") != "sentinelone:uam-u1" {
		t.Fatalf("pass 1 %+v", run)
	}
	if all := strings.Join(calls, "\n"); strings.Contains(all, "/threats/") {
		t.Fatalf("threats touched while unified alerts are open:\n%s", all)
	}
	// pass 2: the other two unified alerts; pass 3: none left, so the two oldest threats, with a note
	s.AutoClose(context.Background(), listed)
	run = s.AutoClose(context.Background(), listed)
	if run.Count != 2 || len(run.Errors) != 0 || strings.Join(run.Closed, ",") != "sentinelone:t1" {
		t.Fatalf("pass 3 %+v", run)
	}
	all := strings.Join(calls, "\n")
	for _, want := range []string{`/threats/analyst-verdict {"data":{"analystVerdict":"true_positive"},"filter":{"createdAt__lt":"`,
		`/threats/notes {"data":{"text":"[Pyramid] auto-closed`, `/threats/incident {"data":{"incidentStatus":"resolved"},"filter":{"createdAt__lt":"`,
		`"incidentStatuses":["unresolved","in_progress"],"siteIds":["9"]`, `S1/alert/analystVerdictUpdate`, `TRUE_POSITIVE_BENIGN`, `S1/alert/addNote`, `S1/alert/statusUpdate`} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %s in\n%s", want, all)
		}
	}
	// the cut-off takes the two oldest (0 and 10 min) and not the third (20 min)
	for _, c := range calls {
		if strings.HasPrefix(c, "/threats/") {
			var body struct{ Filter M }
			json.Unmarshal([]byte(c[strings.Index(c, " ")+1:]), &body)
			to, _ := time.Parse(time.RFC3339, str(body.Filter, "createdAt__lt"))
			if before(to) != 2 {
				t.Errorf("cut-off %s covers %d threats", to, before(to))
			}
		}
	}
	if strings.Contains(all, `"1"`) {
		t.Errorf("Acme touched:\n%s", all)
	}
	// a job of the last pass still running in SentinelOne: the next pass sends nothing
	uamOpen = []time.Time{base}
	s.acPending.to, s.acPending.at = base.Add(time.Hour), time.Now()
	n := len(calls)
	run = s.AutoClose(context.Background(), listed)
	if run.Count != 0 || len(calls) != n || len(run.Warnings) != 1 || !strings.Contains(run.Warnings[0], "waiting for SentinelOne") {
		t.Fatalf("pending pass %+v, calls %v", run, calls[n:])
	}
}

// The fetched file is found only through the agent's upload activity: download-from-cloud (SentinelOne's
// own cloud sample, with a password Pyramid does not know) must never count as fetched.
func TestS1FetchedFile(t *testing.T) {
	var seen []string
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		switch {
		case strings.HasSuffix(r.URL.Path, "/activities"):
			q := r.URL.Query()
			if q.Get("activityTypes") != "86" || q.Get("threatIds") == "" {
				t.Errorf("activities query %v", q)
			}
			if q.Get("threatIds") == "t1" {
				json.NewEncoder(w).Encode(M{"data": []any{M{"data": M{"downloadUrl": "/agents/9/uploads/77", "fileDisplayName": "D09F.xlsm"}}}})
				return
			}
			json.NewEncoder(w).Encode(M{"data": []any{}})
		case strings.HasSuffix(r.URL.Path, "/download-from-cloud"):
			json.NewEncoder(w).Encode(M{"data": M{"downloadUrl": "https://example.invalid/pe/malicious/abc"}})
		default:
			w.WriteHeader(500)
		}
	}, Config{})
	f, err := s.FetchedFile(context.Background(), Alert{ID: "t1"})
	if err != nil || f.Name != "D09F.xlsm.zip" || f.URL != s1+"/agents/9/uploads/77" {
		t.Fatalf("t1: %+v %v", f, err)
	}
	if _, err := s.FetchedFile(context.Background(), Alert{ID: "t2"}); err != ErrNotReady {
		t.Fatalf("t2: %v (%v)", err, seen)
	}
	for _, p := range seen {
		if strings.HasSuffix(p, "/download-from-cloud") {
			t.Fatalf("asked download-from-cloud: %v", seen)
		}
	}
}
