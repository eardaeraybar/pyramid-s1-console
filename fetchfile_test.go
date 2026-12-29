package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pyramid/sources"
)

// fetchSrc is a fake source with an uploaded file for record 2 only.
type fetchSrc struct {
	fakeSrc
	calls []string
}

func (f *fetchSrc) CanFetchFile(a sources.Alert) bool { return a.ID != "3" }
func (f *fetchSrc) FetchFile(_ context.Context, a sources.Alert, password, note string) (string, error) {
	f.calls = append(f.calls, a.ID+":"+password+":"+note)
	return "", nil
}
func (f *fetchSrc) FetchedFile(_ context.Context, a sources.Alert) (sources.FetchedFile, error) {
	if a.ID != "2" {
		return sources.FetchedFile{}, sources.ErrNotReady
	}
	return sources.FetchedFile{Name: "x.zip", URL: "https://example.invalid/x"}, nil
}
func (f *fetchSrc) DownloadFetched(context.Context, sources.FetchedFile) ([]byte, error) {
	return []byte("PK\x03\x04zip"), nil
}

func TestFetchFile(t *testing.T) {
	src := &fetchSrc{fakeSrc: fakeSrc{lists: []sources.ListResult{list(al("1", "high", 0), al("2", "high", 0), al("3", "high", 0))}}}
	h := newHub([]sources.Source{src}, 30, true, "", "")
	h.poll(h.slots[0])
	s := &server{hub: h}
	call := func(fn func(w2 *httptest.ResponseRecorder, body string), body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		fn(w, body)
		return w
	}
	post := func(h func(w *httptest.ResponseRecorder, body string), body string) (int, map[string]any) {
		w := call(h, body)
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	fetch := func(w *httptest.ResponseRecorder, body string) {
		s.fetchFile(w, httptest.NewRequest("POST", "/api/fetch-file", strings.NewReader(body)))
	}
	status := func(w *httptest.ResponseRecorder, body string) {
		s.fetchFileStatus(w, httptest.NewRequest("POST", "/api/fetch-file/status", strings.NewReader(body)))
	}
	dl := func(w *httptest.ResponseRecorder, body string) {
		s.fetchFileDownload(w, httptest.NewRequest("POST", "/api/fetch-file/download", strings.NewReader(body)))
	}
	for _, body := range []string{
		`{"uid":"sentinelone:1","password":"short","analyst":"x"}`,        // weak password
		`{"uid":"sentinelone:1","password":"Abcdefgh12!","analyst":""}`,   // no name
		`{"uid":"sentinelone:3","password":"Abcdefgh12!","analyst":"x"}`,  // no file
		`{"uid":"sentinelone:9","password":"Abcdefgh12!","analyst":"x"}`,  // not listed
		`{"uid":"sentinelone:1","password":"Abcd efgh12!","analyst":"x"}`, // space
	} {
		if code, _ := post(fetch, body); code == 200 {
			t.Errorf("%s: accepted", body)
		}
	}
	if len(src.calls) != 0 {
		t.Fatalf("sent: %v", src.calls)
	}
	if code, out := post(fetch, `{"uid":"sentinelone:1","password":"Abcdefgh12!","note":"sandbox","analyst":"Ayşe"}`); code != 200 || out["results"].([]any)[0].(map[string]any)["ok"] != true {
		t.Fatalf("fetch: %d %v", code, out)
	}
	if want := "1:Abcdefgh12!:[Pyramid] Ayşe: fetch threat file requested\nsandbox"; strings.Join(src.calls, "|") != want {
		t.Fatalf("calls %q", src.calls)
	}
	if _, out := post(status, `{"uid":"sentinelone:1"}`); out["ready"] != false {
		t.Fatalf("status 1: %v", out)
	}
	if _, out := post(status, `{"uid":"sentinelone:2"}`); out["ready"] != true || out["file_name"] != "x.zip" {
		t.Fatalf("status 2: %v", out)
	}
	if code, _ := post(dl, `{"uid":"sentinelone:1","analyst":"x"}`); code != 409 {
		t.Fatalf("download not ready: %d", code)
	}
	w := call(dl, `{"uid":"sentinelone:2","analyst":"x"}`)
	if w.Code != 200 || w.Body.String() != "PK\x03\x04zip" || !strings.Contains(w.Header().Get("Content-Disposition"), `filename="x.zip"`) {
		t.Fatalf("download: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	// the password never reaches the audit log
	b, _ := json.Marshal(h.auditMem)
	if strings.Contains(string(b), "Abcdefgh12!") {
		t.Fatal("password in audit log")
	}
}

func TestFetchFileBatch(t *testing.T) {
	src := &fetchSrc{fakeSrc: fakeSrc{lists: []sources.ListResult{list(al("1", "high", 0), al("2", "high", 0), al("3", "high", 0))}}}
	h := newHub([]sources.Source{src}, 30, true, "", "")
	h.poll(h.slots[0])
	s := &server{hub: h}
	do := func(fn func(http.ResponseWriter, *http.Request), body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		fn(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		return w
	}
	// one request: 1 and 2 are sent, 3 (no file) and 9 (gone) fail on their own; duplicates once
	w := do(s.fetchFile, `{"uids":["sentinelone:1","sentinelone:2","sentinelone:3","sentinelone:9","sentinelone:1"],"password":"Abcdefgh12!","analyst":"Ayşe"}`)
	var out struct{ Results []sources.CloseResult }
	json.Unmarshal(w.Body.Bytes(), &out)
	ok := map[string]bool{}
	for _, r := range out.Results {
		ok[r.UID] = r.OK
	}
	if w.Code != 200 || len(out.Results) != 4 || !ok["sentinelone:1"] || !ok["sentinelone:2"] || ok["sentinelone:3"] || ok["sentinelone:9"] {
		t.Fatalf("batch: %d %s", w.Code, w.Body.String())
	}
	if len(src.calls) != 2 || !strings.Contains(src.calls[0], "(batch of 2)") {
		t.Fatalf("calls %q", src.calls)
	}
	// a weak password stops the whole batch
	if w := do(s.fetchFile, `{"uids":["sentinelone:1"],"password":"weak","analyst":"x"}`); w.Code != 400 {
		t.Fatalf("weak password: %d", w.Code)
	}
	if w := do(s.fetchFile, `{"uid":"sentinelone:1","uids":["sentinelone:2"],"password":"Abcdefgh12!","analyst":"x"}`); w.Code != 400 {
		t.Fatalf("uid+uids: %d", w.Code)
	}
	w = do(s.fetchFileStatus, `{"uids":["sentinelone:1","sentinelone:2","sentinelone:3"]}`)
	var stt struct {
		Files []struct {
			UID   string
			Ready bool
			Name  string `json:"file_name"`
			Error string
		}
	}
	json.Unmarshal(w.Body.Bytes(), &stt)
	got := map[string]string{}
	for _, f := range stt.Files {
		got[f.UID] = fmt.Sprintf("%v %s%v", f.Ready, f.Name, f.Error != "")
	}
	if got["sentinelone:1"] != "false false" || got["sentinelone:2"] != "true x.zipfalse" || got["sentinelone:3"] != "false true" {
		t.Fatalf("status: %v", got)
	}
	// bundle: only record 2 is ready
	if w := do(s.fetchFileDownloadAll, `{"uids":["sentinelone:1"],"analyst":"x"}`); w.Code != 409 {
		t.Fatalf("nothing ready: %d", w.Code)
	}
	w = do(s.fetchFileDownloadAll, `{"uids":["sentinelone:1","sentinelone:2","sentinelone:3"],"analyst":"x"}`)
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if w.Code != 200 || err != nil {
		t.Fatalf("bundle: %d %v", w.Code, err)
	}
	names := []string{}
	var man string
	for _, f := range zr.File {
		names = append(names, f.Name)
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		if f.Name == "MANIFEST.txt" {
			man = string(b)
		} else if string(b) != "PK\x03\x04zip" {
			t.Errorf("%s content %q", f.Name, b)
		}
	}
	if len(names) != 2 || !strings.HasSuffix(names[0], "_2_x.zip") || !strings.Contains(man, "MISSING  sentinelone:1") || !strings.Contains(man, "SKIPPED  sentinelone:3") {
		t.Fatalf("bundle files %v\n%s", names, man)
	}
	b, _ := json.Marshal(h.auditMem)
	if strings.Contains(string(b), "Abcdefgh12!") || strings.Contains(man, "Abcdefgh12!") {
		t.Fatal("password leaked")
	}
}
