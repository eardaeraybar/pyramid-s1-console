package sources

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestS1ClosedSince(t *testing.T) {
	from := time.Date(2026, 12, 25, 20, 0, 0, 0, time.UTC)
	th := func(id, created, updated string) M {
		return M{"id": id, "threatInfo": M{"threatName": "x", "createdAt": created, "updatedAt": updated, "incidentStatus": "resolved"}}
	}
	ua := func(id, ext, created, updated string) M {
		return M{"node": M{"id": id, "externalId": ext, "name": "n", "severity": "HIGH", "status": "RESOLVED", "createdAt": created, "updatedAt": updated}}
	}
	before, in, upd := "2026-12-24T10:00:00Z", "2026-12-26T10:00:00Z", "2026-12-26T12:00:00Z"
	s := newS1(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case s1 + "/sites":
			json.NewEncoder(w).Encode(M{"data": M{"sites": []any{M{"id": "1", "name": "Acme"}, M{"id": "2", "name": "Simlab"}}}})
		case s1 + "/threats":
			if q.Get("siteIds") != "1" || q.Get("incidentStatuses") != "resolved" || q.Get("updatedAt__gte") != "2026-12-25T20:00:00Z" {
				t.Errorf("threat query %s", q.Encode())
			}
			page(w, []any{th("T1", in, upd)}, "", 1)
		case uamPath:
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "alertHistory") {
				ev := M{"createdAt": "2026-12-26T11:00:00.5Z", "eventType": "STATUS"}
				if strings.Contains(string(b), `"id":"stale"`) {
					ev["createdAt"] = "2026-12-24T11:00:00Z"
				}
				json.NewEncoder(w).Encode(M{"data": M{"alertHistory": M{"edges": []any{M{"node": ev}, M{"node": M{"createdAt": upd, "eventType": "NOTE"}}}}}})
				return
			}
			if !strings.Contains(string(b), `"RESOLVED"`) || !strings.Contains(string(b), `"scopeIds":["1"]`) {
				t.Errorf("unified query %s", b)
			}
			json.NewEncoder(w).Encode(M{"data": M{"alerts": M{"totalCount": 4, "pageInfo": M{"hasNextPage": false}, "edges": []any{
				ua("u1", "T1", in, upd), ua("new", "x", in, upd), ua("old", "y", before, upd), ua("stale", "z", before, upd)}}}})
		}
	}, Config{SiteIDs: "1,2"})
	l, notes, err := s.ClosedSince(context.Background(), from, func(n string) bool { return n == "Simlab" })
	if err != nil || len(notes) != 0 {
		t.Fatal(err, notes)
	}
	got := map[string]string{}
	for _, a := range l {
		got[a.ID] = a.At.UTC().Format("15:04") + a.Site
	}
	if len(got) != 3 || got["T1"] != "12:00Acme" || got["new"] != "12:00Acme" || got["old"] != "11:00Acme" {
		t.Fatalf("got %v", got)
	}
	if s.sampleUAM.Load() != nil {
		t.Error("a closed alert became the permission-check sample")
	}
}
