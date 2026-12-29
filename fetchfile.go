package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"pyramid/sources"
)

// Fetch threat file (SentinelOne): the agent uploads the threat's file as a password-protected zip
// to the SentinelOne cloud; Pyramid then downloads it for the browser. One record or up to
// maxFetchBatch at once (one password for the batch). The password is never written to the audit
// log or to the note; the zips are passed through as they are.

const maxFetchBatch = 100

type fetchReq struct {
	UID      string   `json:"uid"`
	UIDs     []string `json:"uids"`
	Password string   `json:"password"`
	Note     string   `json:"note"`
	Analyst  string   `json:"analyst"`
}

func (r *fetchReq) single() bool { return len(r.UIDs) == 0 }

type fetchJob struct {
	a  sources.Alert
	ff sources.FileFetcher
}

// decodeFetch reads a request and checks the analyst's name when needName; false = error written.
func decodeFetch(w http.ResponseWriter, r *http.Request, req *fetchReq, needName bool) bool {
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid request: " + err.Error()})
		return false
	}
	req.Note, req.Analyst = strings.TrimSpace(req.Note), strings.TrimSpace(req.Analyst)
	if needName && (req.Analyst == "" || len(req.Analyst) > 64 || strings.ContainsAny(req.Analyst, "\r\n\t")) {
		writeJSON(w, 400, map[string]string{"error": "enter your name (1-64 characters) in Settings or in the dialog"})
		return false
	}
	if !req.single() && (len(req.UIDs) > maxFetchBatch || req.UID != "") {
		writeJSON(w, 400, map[string]string{"error": "send 1-" + strconv.Itoa(maxFetchBatch) + " records"})
		return false
	}
	return true
}

// fetchOne resolves a record to a source that can fetch its file; the error is for the user.
func (s *server) fetchOne(uid string) (fetchJob, int, string) {
	sl, a, ok := s.hub.find(uid)
	if !ok {
		return fetchJob{}, 404, "record is no longer in the open list (it may have been closed)"
	}
	ff, ok := sl.src.(sources.FileFetcher)
	switch {
	case !ok || !ff.CanFetchFile(a):
		return fetchJob{}, 400, "this record has no file to fetch (SentinelOne threats only)"
	case !sl.src.ActionsEnabled():
		return fetchJob{}, 400, sl.src.Label() + " is read-only (actions_enabled is false)"
	}
	return fetchJob{a, ff}, 200, ""
}

// fetchTarget resolves a single-record request (uid), or writes the error.
func (s *server) fetchTarget(w http.ResponseWriter, r *http.Request, req *fetchReq, needName bool) (sources.Alert, sources.FileFetcher, bool) {
	if !decodeFetch(w, r, req, needName) {
		return sources.Alert{}, nil, false
	}
	if !req.single() {
		writeJSON(w, 400, map[string]string{"error": "send one record (uid)"})
		return sources.Alert{}, nil, false
	}
	j, code, msg := s.fetchOne(req.UID)
	if code != 200 {
		writeJSON(w, code, map[string]string{"error": msg})
		return sources.Alert{}, nil, false
	}
	return j.a, j.ff, true
}

// fetchJobs resolves a batch: the records that can be fetched, and a failed result for each other.
func (s *server) fetchJobs(uids []string) ([]fetchJob, []sources.CloseResult) {
	var jobs []fetchJob
	var bad []sources.CloseResult
	seen := map[string]bool{}
	for _, uid := range uids {
		if seen[uid] {
			continue
		}
		seen[uid] = true
		j, code, msg := s.fetchOne(uid)
		if code != 200 {
			bad = append(bad, sources.CloseResult{UID: uid, Error: msg})
			continue
		}
		jobs = append(jobs, j)
	}
	return jobs, bad
}

// fetchFile asks the agent on each record's endpoint to upload the threat's file.
func (s *server) fetchFile(w http.ResponseWriter, r *http.Request) {
	var req fetchReq
	if !decodeFetch(w, r, &req, true) {
		return
	}
	if len(req.Note) > 8000 {
		writeJSON(w, 400, map[string]string{"error": "the note can be at most 8000 characters"})
		return
	}
	if err := sources.CheckFetchPassword(req.Password); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	var jobs []fetchJob
	var results []sources.CloseResult
	if req.single() {
		j, code, msg := s.fetchOne(req.UID)
		if code != 200 {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		jobs = []fetchJob{j}
	} else {
		jobs, results = s.fetchJobs(req.UIDs)
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute+time.Duration(len(jobs))*10*time.Second)
	defer cancel()
	note := "[Pyramid] " + req.Analyst + ": fetch threat file requested"
	if len(jobs) > 1 {
		note += " (batch of " + strconv.Itoa(len(jobs)) + ")"
	}
	if req.Note != "" {
		note += "\n" + req.Note
	}
	for _, j := range jobs {
		warn, err := j.ff.FetchFile(ctx, j.a, req.Password, note)
		res := sources.CloseResult{UID: j.a.UID, OK: err == nil, Warning: warn}
		if err != nil {
			res.Error = err.Error()
		}
		rec := map[string]any{
			"action": "fetch-file", "client": clientOf(r), "analyst": req.Analyst, "source": j.a.Source, "id": j.a.ID, "title": j.a.Title,
			"host": j.a.Host, "file": j.a.Extra["file_path"], "sha1": j.a.Extra["sha1"], "note": req.Note, "ok": res.OK, "error": res.Error, "warning": res.Warning,
		}
		if !req.single() {
			rec["batch"] = len(req.UIDs)
		}
		s.hub.audit(rec)
		results = append(results, res)
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

// fetchFileStatus tells whether the uploaded file can be downloaded: {ready, file_name} for one
// record (uid), {files: [{uid, ready, file_name, error}]} for a batch (uids).
func (s *server) fetchFileStatus(w http.ResponseWriter, r *http.Request) {
	var req fetchReq
	if !decodeFetch(w, r, &req, false) {
		return
	}
	if req.single() {
		a, ff, ok := s.fetchTargetUID(w, req.UID)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		f, err := ff.FetchedFile(ctx, a)
		switch {
		case errors.Is(err, sources.ErrNotReady):
			writeJSON(w, 200, map[string]any{"ready": false})
		case err != nil:
			writeJSON(w, 502, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, 200, map[string]any{"ready": true, "file_name": f.Name})
		}
		return
	}
	type st struct {
		UID   string `json:"uid"`
		Ready bool   `json:"ready"`
		Name  string `json:"file_name,omitempty"`
		Error string `json:"error,omitempty"`
	}
	jobs, bad := s.fetchJobs(req.UIDs)
	out := make([]st, 0, len(req.UIDs))
	for _, b := range bad {
		out = append(out, st{UID: b.UID, Error: b.Error})
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res := make([]st, len(jobs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			f, err := j.ff.FetchedFile(ctx, j.a)
			res[i] = st{UID: j.a.UID, Ready: err == nil, Name: f.Name}
			if err != nil && !errors.Is(err, sources.ErrNotReady) {
				res[i].Error = err.Error()
			}
		}()
	}
	wg.Wait()
	writeJSON(w, 200, map[string]any{"files": append(out, res...)})
}

func (s *server) fetchTargetUID(w http.ResponseWriter, uid string) (sources.Alert, sources.FileFetcher, bool) {
	j, code, msg := s.fetchOne(uid)
	if code != 200 {
		writeJSON(w, code, map[string]string{"error": msg})
		return sources.Alert{}, nil, false
	}
	return j.a, j.ff, true
}

// fetchFileDownload passes the uploaded zip to the browser (a POST, so another site cannot start it).
func (s *server) fetchFileDownload(w http.ResponseWriter, r *http.Request) {
	var req fetchReq
	a, ff, ok := s.fetchTarget(w, r, &req, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	f, err := ff.FetchedFile(ctx, a)
	var data []byte
	if err == nil {
		data, err = ff.DownloadFetched(ctx, f)
	}
	s.hub.audit(map[string]any{
		"action": "fetch-file-download", "client": clientOf(r), "analyst": req.Analyst, "source": a.Source, "id": a.ID, "title": a.Title,
		"host": a.Host, "file": f.Name, "bytes": len(data), "ok": err == nil, "error": errText(err),
	})
	switch {
	case errors.Is(err, sources.ErrNotReady):
		writeJSON(w, 409, map[string]string{"error": "the file has not been fetched from the endpoint yet"})
		return
	case err != nil:
		writeJSON(w, 502, map[string]string{"error": err.Error()})
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", `attachment; filename="`+f.Name+`"`)
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(200)
	w.Write(data)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// fetchFileDownloadAll streams one zip holding the uploaded zip of every ready record in a batch
// (stored, not recompressed; each inner zip keeps its own password). MANIFEST.txt inside lists
// what is in it and why the others are missing. Only names go in the manifest, never passwords.
func (s *server) fetchFileDownloadAll(w http.ResponseWriter, r *http.Request) {
	var req fetchReq
	if !decodeFetch(w, r, &req, true) {
		return
	}
	if req.single() {
		req.UIDs = []string{req.UID}
	}
	jobs, bad := s.fetchJobs(req.UIDs)
	if len(jobs) == 0 {
		writeJSON(w, 400, map[string]string{"error": "none of the records has a file to fetch"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	// find the ready ones first, so that "nothing is ready" is a plain error, not an empty zip
	type ready struct {
		j fetchJob
		f sources.FetchedFile
	}
	var got []ready
	var lines []string
	for _, b := range bad {
		lines = append(lines, "SKIPPED  "+b.UID+": "+b.Error)
	}
	for _, j := range jobs {
		f, err := j.ff.FetchedFile(ctx, j.a)
		switch {
		case errors.Is(err, sources.ErrNotReady):
			lines = append(lines, "MISSING  "+j.a.UID+" ("+j.a.Host+"): not fetched from the endpoint yet")
		case err != nil:
			lines = append(lines, "ERROR    "+j.a.UID+" ("+j.a.Host+"): "+err.Error())
		default:
			got = append(got, ready{j, f})
		}
	}
	if len(got) == 0 {
		writeJSON(w, 409, map[string]string{"error": "none of the files has been fetched from the endpoints yet"})
		return
	}
	name := "pyramid-threat-files-" + time.Now().Format("20060102-150405") + ".zip"
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(200)
	zw := zip.NewWriter(w)
	used := map[string]bool{}
	total := 0
	for _, g := range got {
		data, err := g.j.ff.DownloadFetched(ctx, g.f)
		inner := ""
		if err == nil {
			inner = bundleName(g.j.a, g.f.Name, used)
			var fw io.Writer
			fw, err = zw.CreateHeader(&zip.FileHeader{Name: inner, Method: zip.Store, Modified: time.Now()})
			if err == nil {
				_, err = fw.Write(data)
			}
		}
		if err != nil {
			lines = append(lines, "ERROR    "+g.j.a.UID+" ("+g.j.a.Host+"): "+err.Error())
		} else {
			total++
			lines = append(lines, "OK       "+inner+"  <- "+g.j.a.UID+" host "+g.j.a.Host+" sha1 "+extraStr(g.j.a, "sha1"))
		}
		s.hub.audit(map[string]any{
			"action": "fetch-file-download", "client": clientOf(r), "analyst": req.Analyst, "source": g.j.a.Source, "id": g.j.a.ID, "title": g.j.a.Title,
			"host": g.j.a.Host, "file": inner, "bytes": len(data), "ok": err == nil, "error": errText(err), "batch": len(req.UIDs),
		})
	}
	man := "Pyramid threat files, " + time.Now().Format(time.RFC3339) + ", requested by " + req.Analyst + "\n" +
		strconv.Itoa(total) + " of " + strconv.Itoa(len(req.UIDs)) + " records included. Each inner zip is password-protected\n" +
		"with the password used when its file was fetched. The files are likely LIVE MALWARE.\n\n" +
		strings.Join(lines, "\n") + "\n"
	if fw, err := zw.CreateHeader(&zip.FileHeader{Name: "MANIFEST.txt", Method: zip.Store, Modified: time.Now()}); err == nil {
		io.WriteString(fw, man)
	}
	zw.Close()
}

// bundleName names a record's zip inside the bundle: host_threatid_file.zip, unique.
func bundleName(a sources.Alert, file string, used map[string]bool) string {
	base := sources.SafeFileName(strings.TrimSuffix(file, ".zip"))
	pre := sources.SafeFileName(first(a.Host, "host") + "_" + a.ID)
	n := pre + "_" + base + ".zip"
	for i := 2; used[strings.ToLower(n)]; i++ {
		n = pre + "_" + base + "-" + strconv.Itoa(i) + ".zip"
	}
	used[strings.ToLower(n)] = true
	return n
}

func extraStr(a sources.Alert, k string) string {
	if v, ok := a.Extra[k].(string); ok && v != "" {
		return v
	}
	return "-"
}
