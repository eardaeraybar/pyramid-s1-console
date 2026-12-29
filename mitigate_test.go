package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"pyramid/sources"
)

// mitSrc is a fake source that records mitigation calls.
type mitSrc struct {
	fakeSrc
	calls []string
}

func (m *mitSrc) MitigationActions(sources.Alert) []sources.Option {
	return []sources.Option{{ID: "kill"}, {ID: "unquarantine"}}
}
func (m *mitSrc) Mitigate(_ context.Context, a sources.Alert, action, note string) (string, error) {
	m.calls = append(m.calls, a.ID+":"+action+":"+note)
	return "", nil
}

// The typed confirmation guards every mitigation: the host name for one record, the count for
// several; nothing reaches the source until it matches.
func TestMitigateConfirm(t *testing.T) {
	a1, a2 := al("1", "high", 0), al("2", "high", 0)
	a1.Host, a2.Host = "PC-01", "PC-02"
	src := &mitSrc{fakeSrc: fakeSrc{lists: []sources.ListResult{list(a1, a2)}}}
	h := newHub([]sources.Source{src}, 30, true, "", "")
	h.poll(h.slots[0])
	s := &server{hub: h}
	post := func(body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		s.mitigate(w, httptest.NewRequest("POST", "/api/mitigate", strings.NewReader(body)))
		var out map[string]any
		json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	for _, body := range []string{
		`{"uids":["sentinelone:1"],"action":"kill","confirm":"PC-02","analyst":"x"}`,
		`{"uids":["sentinelone:1","sentinelone:2"],"action":"kill","confirm":"PC-01","analyst":"x"}`,
		`{"uids":["sentinelone:1"],"action":"kill","confirm":"PC-01","analyst":""}`,
	} {
		if code, _ := post(body); code != 400 {
			t.Errorf("%s: code %d, want 400", body, code)
		}
	}
	if code, out := post(`{"uids":["sentinelone:1"],"action":"rollback","confirm":"PC-01","analyst":"x"}`); code != 200 || !strings.Contains(out["results"].([]any)[0].(map[string]any)["error"].(string), "not available") {
		t.Errorf("rollback: %d %v", code, out)
	}
	if len(src.calls) != 0 {
		t.Fatalf("mitigated without confirmation: %v", src.calls)
	}
	if code, _ := post(`{"uid":"sentinelone:1","action":"kill","confirm":"pc-01","analyst":"Ayşe"}`); code != 200 {
		t.Fatalf("single: %d", code)
	}
	if code, _ := post(`{"uids":["sentinelone:1","sentinelone:2"],"action":"unquarantine","note":"why","confirm":"2","analyst":"Ayşe"}`); code != 200 {
		t.Fatalf("bulk: %d", code)
	}
	want := []string{"1:kill:[Pyramid] Ayşe: kill", "1:unquarantine:[Pyramid] Ayşe: unquarantine\nwhy", "2:unquarantine:[Pyramid] Ayşe: unquarantine\nwhy"}
	if strings.Join(src.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %q", src.calls)
	}
}
