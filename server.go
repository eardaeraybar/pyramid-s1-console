package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pyramid/sources"
)

//go:embed web
var webFS embed.FS

const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
	"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

type server struct {
	closeGuard   GuardRules
	hub          *Hub
	info         map[string]any
	allowedHosts map[string]bool
	user, pass   string
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(sub))
	mux.HandleFunc("GET /api/alerts", s.alerts)
	mux.HandleFunc("GET /api/meta", s.meta)
	mux.HandleFunc("GET /api/detail", s.detail)
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("POST /api/close", s.close)
	mux.HandleFunc("GET /api/report", s.report)
	mux.HandleFunc("GET /api/report.csv", s.reportCSV)
	mux.HandleFunc("POST /api/claim", s.claim)
	mux.HandleFunc("GET /api/assignees", s.assignees)
	mux.HandleFunc("POST /api/assign", s.assign)
	mux.HandleFunc("POST /api/note", s.note)
	mux.HandleFunc("POST /api/status", s.status)
	mux.HandleFunc("POST /api/mitigate", s.mitigate)
	mux.HandleFunc("POST /api/fetch-file", s.fetchFile)
	mux.HandleFunc("POST /api/fetch-file/status", s.fetchFileStatus)
	mux.HandleFunc("POST /api/fetch-file/download", s.fetchFileDownload)
	mux.HandleFunc("POST /api/fetch-file/download-all", s.fetchFileDownloadAll)
	mux.HandleFunc("GET /api/resolved", s.resolvedH)
	mux.HandleFunc("POST /api/notify-test", s.notifyTest)
	mux.HandleFunc("POST /api/interval", s.setInterval)
	mux.HandleFunc("POST /api/refresh", s.refresh)
	mux.HandleFunc("GET /api/audit", s.auditLog)
	mux.HandleFunc("GET /api/info", s.infoH)
	return s.guard(mux)
}

func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if s.pass != "" {
			u, p, ok := r.BasicAuth()
			if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(s.user)) != 1 ||
				subtle.ConstantTimeCompare([]byte(p), []byte(s.pass)) != 1 {
				h.Set("WWW-Authenticate", `Basic realm="Pyramid", charset="UTF-8"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		} else if !s.allowedHosts[strings.ToLower(r.Host)] {
			// DNS rebinding protection
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			// CSRF: another origin cannot send this header + JSON body without a preflight
			if r.Header.Get("X-SOC") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "missing X-SOC / JSON", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *server) alerts(w http.ResponseWriter, r *http.Request) {
	ver := s.hub.version.Load()
	states, _ := s.hub.snapshot()
	resp := map[string]any{
		"generated": time.Now().UTC().Format(time.RFC3339), "demo": s.hub.demo, "version": ver,
		"interval": s.hub.interval.Load(), "sources": states,
	}
	if since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64); err == nil && since == ver {
		resp["unchanged"] = true
	} else {
		_, all := s.hub.snapshot()
		if all == nil {
			all = []sources.Alert{}
		}
		resp["alerts"] = all
	}
	writeJSON(w, 200, resp)
}

func (s *server) meta(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out := map[string]sources.CloseMeta{}
	for _, sl := range s.hub.slots {
		m := sl.src.CloseOptions(ctx)
		m.Enabled = m.Enabled && sl.src.ActionsEnabled()
		out[sl.src.Key()] = m
	}
	writeJSON(w, 200, map[string]any{"sources": out})
}

func (s *server) lookup(w http.ResponseWriter, r *http.Request) (*slot, sources.Alert, bool) {
	sl, a, ok := s.hub.find(r.URL.Query().Get("uid"))
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "record is no longer in the open list (it may have been closed)"})
	}
	return sl, a, ok
}

func (s *server) detail(w http.ResponseWriter, r *http.Request) {
	sl, a, ok := s.lookup(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	d := sl.src.Detail(ctx, a)
	d.Sections = append(d.Sections, sources.Section{Title: "List record (raw)", Kind: "raw", Tab: "json", Data: a.Raw})
	writeJSON(w, 200, d)
}

func (s *server) events(w http.ResponseWriter, r *http.Request) {
	sl, a, ok := s.lookup(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	writeJSON(w, 200, sl.src.Events(ctx, a))
}

func clientOf(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if u, _, ok := r.BasicAuth(); ok {
		return u + "@" + host
	}
	return host
}

func (s *server) close(w http.ResponseWriter, r *http.Request) {
	var req sources.CloseReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request: " + err.Error()})
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	req.Analyst = strings.TrimSpace(req.Analyst)
	if len(req.UIDs) == 0 || len(req.UIDs) > 1000 || len(req.Note) > 8000 || len(req.Analyst) > 64 {
		writeJSON(w, 400, map[string]string{"error": "send 1-1000 records, a note of at most 8000 characters and a name of at most 64"})
		return
	}
	groups := map[*slot][]sources.Alert{}
	var results []sources.CloseResult
	anyCritical := false
	for _, uid := range req.UIDs {
		sl, a, ok := s.hub.find(uid)
		switch {
		case !ok:
			results = append(results, sources.CloseResult{UID: uid, Error: "not in the open list (it may already be closed)"})
		case !sl.src.ActionsEnabled():
			results = append(results, sources.CloseResult{UID: uid, Error: sl.src.Label() + ": actions are disabled (actions_enabled)"})
		default:
			groups[sl] = append(groups[sl], a)
			anyCritical = anyCritical || a.SevRank >= 4
		}
	}
	// checked against the request size before anything reaches a source system
	if err := s.closeGuard.check(len(req.UIDs), anyCritical, req.Note, strings.TrimSpace(req.Confirm)); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error(), "guard": true})
		return
	}
	guardWhy := s.closeGuard.guarded(len(req.UIDs), anyCritical)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	for sl, items := range groups {
		res := sl.src.Close(ctx, items, req)
		done := map[string]bool{}
		byUID := map[string]sources.Alert{}
		for _, a := range items {
			byUID[a.UID] = a
		}
		for _, x := range res {
			a := byUID[x.UID]
			rec := map[string]any{
				"action": "close", "client": clientOf(r), "analyst": req.Analyst, "source": a.Source, "id": a.ID, "title": a.Title,
				"note": req.Note, "ok": x.OK, "error": x.Error, "sev": a.Severity, "first_seen": a.FirstSeen,
			}
			if guardWhy != "" {
				rec["guarded"] = guardWhy
			}
			if req.Verdict != "" {
				rec["verdict"] = req.Verdict
			}
			s.hub.audit(rec)
			if x.OK {
				done[x.UID] = true
			}
		}
		if len(done) > 0 {
			uids := make([]string, 0, len(done))
			closed := make([]sources.Alert, 0, len(done))
			for u := range done {
				uids = append(uids, u)
				closed = append(closed, byUID[u])
			}
			s.hub.decorate(closed)
			s.hub.recordClosed(closed, req.Analyst)
			s.hub.setClaims(uids, nil)
			s.hub.remove(sl, done)
			go func() { time.Sleep(3 * time.Second); sl.poke() }()
		}
		results = append(results, res...)
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

// claim records who is working on records ("Take"), or clears it again (release).
func (s *server) claim(w http.ResponseWriter, r *http.Request) {
	var req sources.ClaimReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request: " + err.Error()})
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	req.Analyst = strings.TrimSpace(req.Analyst)
	if len(req.UIDs) == 0 || len(req.UIDs) > 1000 || len(req.Note) > 8000 {
		writeJSON(w, 400, map[string]string{"error": "send 1-1000 records and a note of at most 8000 characters"})
		return
	}
	if !req.Release && (req.Analyst == "" || len(req.Analyst) > 64 || strings.ContainsAny(req.Analyst, "\r\n\t")) {
		writeJSON(w, 400, map[string]string{"error": "enter your name (1-64 characters) in Settings or in the dialog"})
		return
	}
	groups := map[*slot][]sources.Alert{}
	var results []sources.CloseResult
	for _, uid := range req.UIDs {
		sl, a, ok := s.hub.find(uid)
		if !ok {
			results = append(results, sources.CloseResult{UID: uid, Error: "not in the open list (it may already be closed)"})
			continue
		}
		groups[sl] = append(groups[sl], a)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	now := time.Now().UTC().Format(time.RFC3339)
	for sl, items := range groups {
		var res []sources.CloseResult
		switch {
		case req.Release:
			// release only clears the console's record; the source status is left as it is
			for _, a := range items {
				res = append(res, sources.CloseResult{UID: a.UID, OK: true})
			}
		case !sl.src.ActionsEnabled():
			for _, a := range items {
				res = append(res, sources.CloseResult{UID: a.UID, OK: true, Warning: sl.src.Label() + " is read-only (actions_enabled): taken in the console only"})
			}
		default:
			res = sl.src.Claim(ctx, items, req)
		}
		byUID := map[string]sources.Alert{}
		for _, a := range items {
			byUID[a.UID] = a
		}
		var ok []string
		for _, x := range res {
			a := byUID[x.UID]
			action := "take"
			if req.Release {
				action = "release"
			}
			s.hub.audit(map[string]any{
				"action": action, "client": clientOf(r), "analyst": req.Analyst, "source": a.Source, "id": a.ID, "title": a.Title,
				"note": req.Note, "ok": x.OK, "error": x.Error, "warning": x.Warning,
			})
			if x.OK {
				ok = append(ok, x.UID)
			}
		}
		if req.Release {
			s.hub.setClaims(ok, nil)
		} else {
			s.hub.setClaims(ok, &sources.Owner{Who: req.Analyst, At: now})
		}
		if len(ok) > 0 && !req.Release {
			go func() { time.Sleep(3 * time.Second); sl.poke() }()
		}
		results = append(results, res...)
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

// assignees lists the users records of a source can be assigned to (?source=key).
func (s *server) assignees(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("source")
	for _, sl := range s.hub.slots {
		if sl.src.Key() != key {
			continue
		}
		as, ok := sl.src.(sources.Assigner)
		if !ok {
			break
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		list, err := as.Assignees(ctx)
		if err != nil {
			writeJSON(w, 502, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []sources.Option{}
		}
		writeJSON(w, 200, map[string]any{"users": list})
		return
	}
	writeJSON(w, 400, map[string]string{"error": "this source does not support assigning"})
}

// assign sets the assignee of records in their source system (user_id "" = unassigned).
func (s *server) assign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UIDs     []string `json:"uids"`
		UserID   string   `json:"user_id"`
		UserName string   `json:"user_name"`
		Analyst  string   `json:"analyst"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request: " + err.Error()})
		return
	}
	req.Analyst = strings.TrimSpace(req.Analyst)
	if len(req.UIDs) == 0 || len(req.UIDs) > 1000 || len(req.UserID) > 40 || len(req.UserName) > 200 {
		writeJSON(w, 400, map[string]string{"error": "send 1-1000 records"})
		return
	}
	if req.Analyst == "" || len(req.Analyst) > 64 || strings.ContainsAny(req.Analyst, "\r\n\t") {
		writeJSON(w, 400, map[string]string{"error": "enter your name (1-64 characters) in Settings or in the dialog"})
		return
	}
	groups := map[*slot][]sources.Alert{}
	var results []sources.CloseResult
	for _, uid := range req.UIDs {
		sl, a, ok := s.hub.find(uid)
		if !ok {
			results = append(results, sources.CloseResult{UID: uid, Error: "not in the open list (it may already be closed)"})
			continue
		}
		groups[sl] = append(groups[sl], a)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	to := req.UserName
	if req.UserID == "" {
		to = "(unassigned)"
	}
	for sl, items := range groups {
		var res []sources.CloseResult
		as, ok := sl.src.(sources.Assigner)
		switch {
		case !ok:
			res = sources.AllFail(items, sl.src.Label()+" records cannot be assigned from here")
		case !sl.src.ActionsEnabled():
			res = sources.AllFail(items, sl.src.Label()+" is read-only (actions_enabled is false)")
		default:
			res = as.Assign(ctx, items, req.UserID)
		}
		byUID := map[string]sources.Alert{}
		for _, a := range items {
			byUID[a.UID] = a
		}
		var done []string
		for _, x := range res {
			a := byUID[x.UID]
			s.hub.audit(map[string]any{
				"action": "assign", "client": clientOf(r), "analyst": req.Analyst, "source": a.Source, "id": a.ID, "title": a.Title,
				"note": "assigned to " + to, "ok": x.OK, "error": x.Error, "warning": x.Warning,
			})
			if x.OK {
				done = append(done, x.UID)
			}
		}
		if len(done) > 0 {
			// the source's assignee is shown from now on, not an earlier console "take"
			s.hub.setClaims(done, nil)
			go func() { time.Sleep(2 * time.Second); sl.poke() }()
		}
		results = append(results, res...)
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

// status sets the status of records in their source system (new, in_progress, resolved).
func (s *server) status(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UIDs    []string `json:"uids"`
		Status  string   `json:"status"`
		Analyst string   `json:"analyst"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request: " + err.Error()})
		return
	}
	req.Analyst = strings.TrimSpace(req.Analyst)
	if len(req.UIDs) == 0 || len(req.UIDs) > 1000 || req.Status == "" || len(req.Status) > 40 {
		writeJSON(w, 400, map[string]string{"error": "send 1-1000 records and a status"})
		return
	}
	if req.Analyst == "" || len(req.Analyst) > 64 || strings.ContainsAny(req.Analyst, "\r\n\t") {
		writeJSON(w, 400, map[string]string{"error": "enter your name (1-64 characters) in Settings or in the dialog"})
		return
	}
	groups := map[*slot][]sources.Alert{}
	var results []sources.CloseResult
	for _, uid := range req.UIDs {
		sl, a, ok := s.hub.find(uid)
		if !ok {
			results = append(results, sources.CloseResult{UID: uid, Error: "not in the open list (it may already be closed)"})
			continue
		}
		groups[sl] = append(groups[sl], a)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	for sl, items := range groups {
		var res []sources.CloseResult
		ss, ok := sl.src.(sources.StatusSetter)
		switch {
		case !ok:
			res = sources.AllFail(items, "the status of "+sl.src.Label()+" records cannot be changed from here")
		case !sl.src.ActionsEnabled():
			res = sources.AllFail(items, sl.src.Label()+" is read-only (actions_enabled is false)")
		default:
			res = ss.SetStatus(ctx, items, req.Status)
		}
		byUID := map[string]sources.Alert{}
		for _, a := range items {
			byUID[a.UID] = a
		}
		done := map[string]bool{}
		for _, x := range res {
			a := byUID[x.UID]
			s.hub.audit(map[string]any{
				"action": "status", "client": clientOf(r), "analyst": req.Analyst, "source": a.Source, "id": a.ID, "title": a.Title,
				"note": "status set to " + req.Status + " (was " + a.Status + ")", "ok": x.OK, "error": x.Error, "warning": x.Warning,
			})
			if x.OK {
				done[x.UID] = true
			}
		}
		if len(done) > 0 {
			if req.Status == "resolved" {
				// resolved records leave the open list, as after Close (but no verdict was set)
				uids := make([]string, 0, len(done))
				closed := make([]sources.Alert, 0, len(done))
				for u := range done {
					uids = append(uids, u)
					closed = append(closed, byUID[u])
				}
				s.hub.decorate(closed)
				s.hub.recordClosed(closed, req.Analyst)
				s.hub.setClaims(uids, nil)
				s.hub.remove(sl, done)
			}
			go func() { time.Sleep(2 * time.Second); sl.poke() }()
		}
		results = append(results, res...)
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

// mitigate runs one endpoint mitigation action (kill, quarantine...) on up to 100 records, one
// SentinelOne call per record so each gets its own result. It changes endpoints, so it takes a
// typed confirmation: the host name for one record, the number of records for several.
func (s *server) mitigate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UID     string   `json:"uid"`
		UIDs    []string `json:"uids"`
		Action  string   `json:"action"`
		Note    string   `json:"note"`
		Confirm string   `json:"confirm"`
		Analyst string   `json:"analyst"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request: " + err.Error()})
		return
	}
	if req.UID != "" {
		req.UIDs = append(req.UIDs, req.UID)
	}
	req.Note, req.Analyst, req.Confirm = strings.TrimSpace(req.Note), strings.TrimSpace(req.Analyst), strings.TrimSpace(req.Confirm)
	if req.Analyst == "" || len(req.Analyst) > 64 || strings.ContainsAny(req.Analyst, "\r\n\t") {
		writeJSON(w, 400, map[string]string{"error": "enter your name (1-64 characters) in Settings or in the dialog"})
		return
	}
	if len(req.UIDs) == 0 || len(req.UIDs) > 100 || len(req.Note) > 8000 {
		writeJSON(w, 400, map[string]string{"error": "send 1-100 records and a note of at most 8000 characters"})
		return
	}
	type job struct {
		sl *slot
		a  sources.Alert
		mi sources.Mitigator
	}
	var jobs []job
	var results []sources.CloseResult
	for _, uid := range req.UIDs {
		sl, a, ok := s.hub.find(uid)
		if !ok {
			results = append(results, sources.CloseResult{UID: uid, Error: "not in the open list (it may already be closed)"})
			continue
		}
		mi, ok := sl.src.(sources.Mitigator)
		allowed := false
		if ok {
			for _, o := range mi.MitigationActions(a) {
				allowed = allowed || o.ID == req.Action
			}
		}
		switch {
		case !allowed:
			results = append(results, sources.CloseResult{UID: uid, Error: "this action is not available for this record (SentinelOne threats only)"})
		case !sl.src.ActionsEnabled():
			results = append(results, sources.CloseResult{UID: uid, Error: sl.src.Label() + " is read-only (actions_enabled is false)"})
		default:
			jobs = append(jobs, job{sl, a, mi})
		}
	}
	if len(jobs) == 0 {
		writeJSON(w, 200, map[string]any{"results": results})
		return
	}
	// the confirmation is checked against the whole request before anything is sent
	want := strconv.Itoa(len(req.UIDs))
	if len(req.UIDs) == 1 && len(jobs) == 1 {
		if want = strings.TrimSpace(jobs[0].a.Host); want == "" {
			want = jobs[0].a.ID
		}
	}
	if !strings.EqualFold(req.Confirm, want) {
		what := "the number of records"
		if len(req.UIDs) == 1 {
			what = "the host name"
		}
		writeJSON(w, 400, map[string]string{"error": "type " + what + ", " + want + ", to confirm"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	note := "[Pyramid] " + req.Analyst + ": " + req.Action
	if req.Note != "" {
		note += "\n" + req.Note
	}
	poke := map[*slot]bool{}
	for _, j := range jobs {
		warn, err := j.mi.Mitigate(ctx, j.a, req.Action, note)
		res := sources.CloseResult{UID: j.a.UID, OK: err == nil, Warning: warn}
		if err != nil {
			res.Error = err.Error()
		}
		s.hub.audit(map[string]any{
			"action": "mitigate", "client": clientOf(r), "analyst": req.Analyst, "source": j.a.Source, "id": j.a.ID, "title": j.a.Title,
			"host": j.a.Host, "mitigation": req.Action, "note": req.Note, "ok": res.OK, "error": res.Error, "warning": res.Warning,
			"batch": len(req.UIDs),
		})
		poke[j.sl] = poke[j.sl] || res.OK
		results = append(results, res)
	}
	for sl, any := range poke {
		if any {
			go func() { time.Sleep(5 * time.Second); sl.poke() }()
		}
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

// note adds a note to records in their source system.
func (s *server) note(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UIDs    []string `json:"uids"`
		Text    string   `json:"text"`
		Analyst string   `json:"analyst"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request: " + err.Error()})
		return
	}
	req.Text, req.Analyst = strings.TrimSpace(req.Text), strings.TrimSpace(req.Analyst)
	if len(req.UIDs) == 0 || len(req.UIDs) > 1000 || req.Text == "" || len(req.Text) > 8000 {
		writeJSON(w, 400, map[string]string{"error": "send 1-1000 records and a note of 1-8000 characters"})
		return
	}
	if req.Analyst == "" || len(req.Analyst) > 64 || strings.ContainsAny(req.Analyst, "\r\n\t") {
		writeJSON(w, 400, map[string]string{"error": "enter your name (1-64 characters) in Settings or in the dialog"})
		return
	}
	text := "[Pyramid] " + req.Analyst + ": " + req.Text
	groups := map[*slot][]sources.Alert{}
	var results []sources.CloseResult
	for _, uid := range req.UIDs {
		sl, a, ok := s.hub.find(uid)
		if !ok {
			results = append(results, sources.CloseResult{UID: uid, Error: "not in the open list (it may already be closed)"})
			continue
		}
		groups[sl] = append(groups[sl], a)
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	for sl, items := range groups {
		var res []sources.CloseResult
		nt, ok := sl.src.(sources.Noter)
		switch {
		case !ok:
			res = sources.AllFail(items, sl.src.Label()+" records cannot get notes from here")
		case !sl.src.ActionsEnabled():
			res = sources.AllFail(items, sl.src.Label()+" is read-only (actions_enabled is false)")
		default:
			res = nt.AddNote(ctx, items, text)
		}
		byUID := map[string]sources.Alert{}
		for _, a := range items {
			byUID[a.UID] = a
		}
		for _, x := range res {
			a := byUID[x.UID]
			s.hub.audit(map[string]any{
				"action": "note", "client": clientOf(r), "analyst": req.Analyst, "source": a.Source, "id": a.ID, "title": a.Title,
				"note": req.Text, "ok": x.OK, "error": x.Error, "warning": x.Warning,
			})
		}
		results = append(results, res...)
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

func (s *server) setInterval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Seconds int `json:"seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Seconds <= 0 {
		writeJSON(w, 400, map[string]string{"error": "seconds is required"})
		return
	}
	v := clampInterval(req.Seconds)
	s.hub.interval.Store(int64(v))
	s.hub.version.Add(1)
	writeJSON(w, 200, map[string]any{"interval": v})
}

func (s *server) refresh(w http.ResponseWriter, r *http.Request) {
	if k := r.URL.Query().Get("source"); k != "" {
		if sl := s.hub.slotOf(k); sl != nil {
			sl.poke()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.hub.wakeAll()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) auditLog(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 500
	}
	limit = min(limit, auditKeep)
	writeJSON(w, 200, map[string]any{"records": s.hub.auditList(limit)})
}

func (s *server) resolvedH(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	days = max(1, min(days, 30))
	writeJSON(w, 200, map[string]any{"records": s.hub.resolvedSince(time.Now().Add(-time.Duration(days) * 24 * time.Hour))})
}

func (s *server) notifyTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request"})
		return
	}
	if s.hub.notifier == nil {
		writeJSON(w, 400, map[string]string{"error": "no webhooks configured"})
		return
	}
	if err := s.hub.notifier.sendTo(req.Name); err != nil {
		writeJSON(w, 502, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *server) infoH(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"interval": s.hub.interval.Load(), "demo": s.hub.demo, "sla": s.hub.sla, "notify": []HookStatus{}, "close_guard": s.closeGuard}
	if s.hub.notifier != nil {
		out["notify"] = s.hub.notifier.status()
	}
	for k, v := range s.info {
		out[k] = v
	}
	writeJSON(w, 200, out)
}
