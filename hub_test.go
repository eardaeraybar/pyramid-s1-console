package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pyramid/sources"
)

// fakeSrc returns the lists in order, one per poll (the last one repeats).
type fakeSrc struct {
	mu    sync.Mutex
	lists []sources.ListResult
}

func (f *fakeSrc) Key() string          { return "sentinelone" }
func (f *fakeSrc) Label() string        { return "SentinelOne" }
func (f *fakeSrc) ActionsEnabled() bool { return true }
func (f *fakeSrc) Endpoint() string     { return "fake" }
func (f *fakeSrc) List(context.Context) (sources.ListResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.lists[0]
	if len(f.lists) > 1 {
		f.lists = f.lists[1:]
	}
	return r, nil
}
func (f *fakeSrc) Detail(context.Context, sources.Alert) sources.Detail { return sources.Detail{} }
func (f *fakeSrc) Events(context.Context, sources.Alert) sources.Detail { return sources.Detail{} }
func (f *fakeSrc) CloseOptions(context.Context) sources.CloseMeta       { return sources.CloseMeta{} }
func (f *fakeSrc) Close(context.Context, []sources.Alert, sources.CloseReq) []sources.CloseResult {
	return nil
}
func (f *fakeSrc) Claim(context.Context, []sources.Alert, sources.ClaimReq) []sources.CloseResult {
	return nil
}

func al(id, sev string, age time.Duration) sources.Alert {
	t := time.Now().Add(-age).UTC().Format(time.RFC3339)
	return sources.Alert{UID: "sentinelone:" + id, Source: "sentinelone", SourceLabel: "SentinelOne", ID: id, Title: "offense " + id,
		Severity: sev, SevRank: sevRank(sev, 0), FirstSeen: t, LastSeen: t, Extra: sources.M{}}
}

func list(a ...sources.Alert) sources.ListResult { return sources.ListResult{Alerts: a} }

// hookServer records the bodies posted to it.
func hookServer(t *testing.T) (*httptest.Server, func() []string) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
}

func testHub(t *testing.T, src *fakeSrc, hookURL string) *Hub {
	h := newHub([]sources.Source{src}, 30, true, "", "")
	h.sla = defaultSLA()
	if hookURL != "" {
		n, err := newNotifier(NotifyConfig{Webhooks: []WebhookConfig{{Name: "t", Format: "generic", URL: hookURL, MinSeverity: "high"}}})
		if err != nil {
			t.Fatal(err)
		}
		h.notifier = n
	}
	return h
}

func TestSLAFor(t *testing.T) {
	c := defaultSLA()
	a := al("1", "critical", 20*time.Minute)
	s := c.slaFor(a)
	if s == nil || s.Stage != "take" || s.Window != 15 {
		t.Fatalf("unowned critical: %+v", s)
	}
	a.SLA = s
	if !breached(a, time.Now()) {
		t.Fatal("20 min old unowned critical should breach the 15 min take SLA")
	}
	a.Owner = &sources.Owner{Who: "x"}
	if s := c.slaFor(a); s == nil || s.Stage != "close" || s.Window != 240 {
		t.Fatalf("owned critical: %+v", s)
	}
	if s := c.slaFor(al("2", "low", time.Hour)); s != nil {
		t.Fatalf("low has no default SLA: %+v", s)
	}
	if err := (SLAConfig{"urgent": {Take: 1}}).validate(); err == nil {
		t.Fatal("unknown severity accepted")
	}
}

// Breaches present at the first poll (e.g. after a restart) are not announced; later ones are, once.
func TestSLABreachNotifiedOnce(t *testing.T) {
	srv, got := hookServer(t)
	old := al("1", "critical", 2*time.Hour)
	src := &fakeSrc{lists: []sources.ListResult{list(old), list(old, al("2", "high", 30*time.Minute))}}
	h := testHub(t, src, srv.URL)
	sl := h.slots[0]

	h.poll(sl)
	h.notifier.wg.Wait()
	if n := len(got()); n != 0 {
		t.Fatalf("first poll sent %d messages: %v", n, got())
	}
	// record 2 is high, 30 min old: inside the 60 min take window, so nothing yet
	h.poll(sl)
	h.notifier.wg.Wait()
	if n := len(got()); n != 1 || !strings.Contains(got()[0], `"event":"new"`) {
		t.Fatalf("want one 'new' message for record 2, got %v", got())
	}
	// make record 2 overdue
	sl.mu.Lock()
	sl.alerts[1].FirstSeen = time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	sl.mu.Unlock()
	h.checkSLA()
	h.checkSLA()
	h.notifier.wg.Wait()
	msgs := got()
	if len(msgs) != 2 || !strings.Contains(msgs[1], `"event":"sla"`) || !strings.Contains(msgs[1], "sentinelone:2") || strings.Contains(msgs[1], "sentinelone:1") {
		t.Fatalf("want exactly one SLA message for record 2, got %v", msgs)
	}
}

// A record that leaves a complete list is recorded as closed in the source, with its owner;
// one closed from the console is not counted twice; truncated polls record nothing.
// A record that is already overdue when it arrives gets one message, not "new" + "SLA breached".
func TestOverdueArrivalOneMessage(t *testing.T) {
	srv, got := hookServer(t)
	src := &fakeSrc{lists: []sources.ListResult{list(), list(al("9", "critical", 3*time.Hour))}}
	h := testHub(t, src, srv.URL)
	h.poll(h.slots[0])
	h.poll(h.slots[0])
	h.checkSLA()
	h.notifier.wg.Wait()
	if m := got(); len(m) != 1 || !strings.Contains(m[0], `"event":"new"`) {
		t.Fatalf("want a single 'new' message, got %v", m)
	}
}

func TestResolvedTracking(t *testing.T) {
	a1, a2, a3 := al("1", "high", time.Hour), al("2", "medium", time.Hour), al("3", "low", time.Hour)
	trunc := list(a3)
	trunc.Truncated = []string{"limit"}
	src := &fakeSrc{lists: []sources.ListResult{list(a1, a2, a3), list(a2, a3), list(a3), trunc, list()}}
	h := testHub(t, src, "")
	sl := h.slots[0]
	h.setClaims([]string{a1.UID}, &sources.Owner{Who: "ayse"})

	h.poll(sl) // primes
	h.poll(sl) // a1 gone in the source
	r := h.resolvedSince(time.Now().Add(-time.Minute))
	if len(r) != 1 || r[0].UID != a1.UID || r[0].Via != "source" || r[0].By != "ayse" || r[0].SLAMet == nil || !*r[0].SLAMet {
		t.Fatalf("after source close: %+v", r)
	}
	h.recordClosed([]sources.Alert{a2}, "mehmet") // closed here; next poll must not add it again
	h.poll(sl)
	r = h.resolvedSince(time.Now().Add(-time.Minute))
	if len(r) != 2 || r[0].Via != "console" || r[0].By != "mehmet" {
		t.Fatalf("after console close: %+v", r)
	}
	h.poll(sl) // truncated: a3 still there, nothing recorded
	h.poll(sl) // previous poll was truncated, so a3 disappearing is not trusted
	if r = h.resolvedSince(time.Now().Add(-time.Minute)); len(r) != 2 {
		t.Fatalf("truncated polls must not record closes: %+v", r)
	}
}

func TestWebhookPayloads(t *testing.T) {
	n, err := newNotifier(NotifyConfig{ConsoleURL: "http://soc:8765/", Webhooks: []WebhookConfig{{Name: "x", Format: "teams", URL: "https://example.invalid"}}})
	if err != nil {
		t.Fatal(err)
	}
	a := al("7", "critical", time.Minute)
	a.Title = "Login <b>failures</b> & [x]"
	a.Link = "https://s1/threat/7"

	b, _ := json.Marshal(n.payload("teams", "new", []sources.Alert{a}))
	s := string(b)
	for _, want := range []string{"application/vnd.microsoft.card.adaptive", "AdaptiveCard", "New Critical SentinelOne record", `\u0026 (x)](https://s1/threat/7)`, "Open Pyramid"} {
		if !strings.Contains(s, want) {
			t.Errorf("teams payload lacks %q: %s", want, s)
		}
	}
	sl := n.payload("slack", "new", []sources.Alert{a}).(map[string]any)["text"].(string)
	if !strings.Contains(sl, "&lt;b&gt;failures") || !strings.Contains(sl, "<https://s1/threat/7|Login") {
		t.Errorf("slack payload not escaped / linked: %s", sl)
	}
	if _, err := newNotifier(NotifyConfig{Webhooks: []WebhookConfig{{Format: "teams"}}}); err == nil {
		t.Error("webhook without url accepted")
	}
	if _, err := newNotifier(NotifyConfig{Webhooks: []WebhookConfig{{Format: "email", URL: "https://x"}}}); err == nil {
		t.Error("unknown format accepted")
	}
	// plain http is refused (except loopback): the URL carries the secret
	h := n.hooks[0]
	h.url = func() (string, error) { return "http://chat.example.com/hook", nil }
	if err := n.post(h, "test", nil); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("http webhook accepted: %v", err)
	}
}

func TestHuman(t *testing.T) {
	for d, want := range map[time.Duration]string{20 * time.Second: "1 min", 45 * time.Minute: "45 min", 77 * time.Minute: "1 h 17 min",
		4 * time.Hour: "4 h", 51 * time.Hour: "2 d 3 h", 72 * time.Hour: "3 d"} {
		if got := human(d); got != want {
			t.Errorf("human(%v) = %q, want %q", d, got, want)
		}
	}
}

// The audit file rotates by size and keeps at most auditFiles old files.
func TestAuditRotate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	for i := 0; i <= auditFiles+1; i++ {
		os.WriteFile(p, []byte(strconv.Itoa(i)), 0o600)
		rotateAudit(p)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("current file not moved")
	}
	if b, _ := os.ReadFile(p + ".1"); string(b) != strconv.Itoa(auditFiles+1) {
		t.Fatalf(".1 = %q", b)
	}
	if b, _ := os.ReadFile(fmt.Sprintf("%s.%d", p, auditFiles)); string(b) != "2" {
		t.Fatalf("oldest kept = %q", b)
	}
	if _, err := os.Stat(fmt.Sprintf("%s.%d", p, auditFiles+1)); !os.IsNotExist(err) {
		t.Fatal("too many files kept")
	}
}

// A truncated site does not stop closes being seen in the other sites.
func TestPartialSitesGone(t *testing.T) {
	b1, b2, p1 := al("1", "high", time.Hour), al("2", "high", time.Hour), al("3", "high", time.Hour)
	b1.Site, b2.Site, p1.Site = "Acme", "Acme", "Simlab"
	part := func(a ...sources.Alert) sources.ListResult {
		return sources.ListResult{Alerts: a, Truncated: []string{"Simlab: limit"}, IncompleteSites: []string{"Simlab"}}
	}
	src := &fakeSrc{lists: []sources.ListResult{part(b1, b2, p1), part(b1)}}
	h := testHub(t, src, "")
	h.poll(h.slots[0])
	h.poll(h.slots[0])
	h.resolvedMu.Lock()
	var ids []string
	for _, r := range h.resolved {
		ids = append(ids, r.ID)
	}
	h.resolvedMu.Unlock()
	if strings.Join(ids, ",") != "2" {
		t.Fatalf("closed %v, want only Acme record 2 (Simlab record 3 may just be past the limit)", ids)
	}
}

// Test-site records are listed but get no SLA, no notification and no report entry.
func TestTestSites(t *testing.T) {
	srv, got := hookServer(t)
	real, bas := al("1", "high", 3*time.Hour), al("2", "high", 3*time.Hour)
	real.Site, bas.Site = "Acme", "Simlab"
	fresh := al("3", "critical", time.Minute)
	fresh.Site = "simlab" // matched without case or accents
	src := &fakeSrc{lists: []sources.ListResult{list(real, bas), list(real, bas, fresh), list()}}
	h := testHub(t, src, srv.URL)
	h.setTestSites([]string{"Sİmlab"})
	sl := h.slots[0]
	h.poll(sl)
	h.poll(sl)
	h.notifier.wg.Wait()
	if len(got()) != 0 {
		t.Fatalf("test-site arrival notified: %v", got())
	}
	_, all := h.snapshot()
	for _, a := range all {
		if (a.Site != "Acme") != a.Test || (a.Test && a.SLA != nil) || (!a.Test && a.SLA == nil) {
			t.Errorf("%s site %s: test=%v sla=%v", a.ID, a.Site, a.Test, a.SLA)
		}
	}
	h.poll(sl) // everything closed in the source
	if r := h.resolvedSince(time.Now().Add(-time.Hour)); len(r) != 1 || r[0].ID != "1" {
		t.Fatalf("resolved %+v, want only the Acme record", r)
	}
	if len(h.resolved) != 1 {
		t.Fatalf("history holds %d records, want no test-site records in it", len(h.resolved))
	}
}

func TestSplitTruncatedTestSites(t *testing.T) {
	h := &Hub{testSites: map[string]bool{nameKey("Simlab"): true}}
	warn, backlog := h.splitTruncated(sources.ListResult{
		IncompleteSites: []string{"Simlab", "Acme"},
		Truncated:       []string{"Simlab: threats: showing 1000 of 9", "Acme: threats: showing 500 of 600", "other"},
	})
	if len(backlog) != 1 || len(warn) != 2 || warn[0] != "Acme: threats: showing 500 of 600" {
		t.Fatalf("warn=%v backlog=%v", warn, backlog)
	}
}

// SentinelOne records with an assignee: the owner is the S1 assignee; a console claim only adds the
// take time when it is the same person, and is dropped once S1 has moved on (after the grace).
func TestOwnerFollowsS1Assignee(t *testing.T) {
	h := testHub(t, &fakeSrc{}, "")
	s1 := func(id, who string, unified bool) sources.Alert {
		a := al(id, "high", time.Hour)
		a.UID, a.Source = "sentinelone:"+id, "sentinelone"
		if unified {
			a.Extra["unified"] = "true"
		} else {
			a.Extra["uam_id"] = "u" + id
		}
		if who != "" {
			a.Extra["assigned_to"] = who
		}
		return a
	}
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	fresh := time.Now().UTC().Format(time.RFC3339)
	h.claims = map[string]sources.Owner{
		"sentinelone:1": {Who: "Gülşen Ada", At: old},   // same person as the S1 assignee
		"sentinelone:2": {Who: "Gülşen Ada", At: old},   // S1 reassigned to someone else
		"sentinelone:3": {Who: "Gülşen Ada", At: old},   // S1 unassigned
		"sentinelone:4": {Who: "Gülşen Ada", At: fresh}, // just taken, S1 not updated yet
		"sentinelone:5": {Who: "Gülşen Ada", At: old},   // legacy threat without a unified alert
	}
	five := s1("5", "", false)
	delete(five.Extra, "uam_id")
	l := []sources.Alert{s1("1", "Gulsen Ada", true), s1("2", "Ahmet Yılmaz", false), s1("3", "", true), s1("4", "", true), five, al("6", "high", time.Hour)}
	l[5].Extra["assigned_to"] = "qr user"
	h.decorate(l)
	want := []struct {
		who, at string
		ext     bool
	}{{"Gulsen Ada", old, false}, {"Ahmet Yılmaz", "", true}, {"", "", false}, {"", "", false}, {"Gülşen Ada", old, false}, {"qr user", "", true}}
	for i, w := range want {
		o := l[i].Owner
		if w.who == "" {
			if o != nil {
				t.Errorf("%d: owner %+v, want none", i+1, o)
			}
			continue
		}
		if o == nil || o.Who != w.who || o.At != w.at || o.External != w.ext {
			t.Errorf("%d: owner %+v, want %+v", i+1, o, w)
		}
	}
	for _, u := range []string{"sentinelone:2", "sentinelone:3"} {
		if _, ok := h.claims[u]; ok {
			t.Errorf("%s: stale claim kept", u)
		}
	}
	for _, u := range []string{"sentinelone:1", "sentinelone:4", "sentinelone:5"} {
		if _, ok := h.claims[u]; !ok {
			t.Errorf("%s: claim dropped", u)
		}
	}
}
