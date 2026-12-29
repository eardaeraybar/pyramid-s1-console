package main

import (
	"testing"
	"time"
)

func TestCloseGuard(t *testing.T) {
	g := CloseGuardConfig{}.rules()
	if g.BulkThreshold != 10 || !g.Critical || g.MinNote != 0 {
		t.Fatalf("defaults: %+v", g)
	}
	long := "confirmed benign admin activity"
	cases := []struct {
		n       int
		crit    bool
		note, c string
		ok      bool
	}{
		{3, false, "", "", true},      // small, no critical: no guard
		{10, false, long, "10", true}, // guarded and confirmed
		{10, false, "", "10", true},   // the note is optional by default
		{10, false, long, "9", false}, // wrong count
		{1, true, long, "", false},    // critical needs the count too
		{1, true, long, "1", true},
	}
	for i, x := range cases {
		if err := g.check(x.n, x.crit, x.note, x.c); (err == nil) != x.ok {
			t.Errorf("case %d: err=%v want ok=%v", i, err, x.ok)
		}
	}
	fifteen := 15
	strict := CloseGuardConfig{MinNote: &fifteen}.rules()
	if strict.check(10, false, "short", "10") == nil || strict.check(10, false, long, "10") != nil {
		t.Error("min_note 15 not enforced")
	}
	zero, no := 0, false
	off := CloseGuardConfig{BulkThreshold: &zero, Critical: &no}.rules()
	if off.guarded(500, true) != "" {
		t.Error("guard should be off")
	}
}

func TestBuildReport(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := func(h float64) string { return now.Add(time.Duration(h * float64(time.Hour))).Format(time.RFC3339) }
	yes, no := true, false
	list := []Resolved{
		// taken after 30 min, closed in console after 2 h
		{Source: "sentinelone", SevRank: 4, FirstSeen: at(-3), TakenAt: at(-2.5), ClosedAt: at(-1), Via: "console", By: "ayse", SLAMet: &yes},
		// closed in console without a take: acknowledged at close (1 h)
		{Source: "sentinelone", SevRank: 3, FirstSeen: at(-5), ClosedAt: at(-4), Via: "console", By: "Ayse", SLAMet: &no},
		// closed in the source, never taken: no MTTA
		{Source: "sentinelone", SevRank: 2, FirstSeen: at(-30), ClosedAt: at(-26), Via: "source"},
		// outside the 7-day window
		{Source: "sentinelone", SevRank: 4, FirstSeen: at(-300), ClosedAt: at(-200), Via: "console", By: "ayse"},
	}
	r := buildReport(list, now, 7, map[string]string{"sentinelone": "SentinelOne"}, time.UTC)
	tot := r.Total
	if tot.Closed != 3 || tot.ViaConsole != 2 || tot.SLAKnown != 2 || tot.SLAMet != 1 {
		t.Fatalf("total: %+v", tot)
	}
	if tot.MTTA == nil || *tot.MTTA != 45 { // median of 30 and 60 min
		t.Errorf("mtta = %v", tot.MTTA)
	}
	if tot.MTTR == nil || *tot.MTTR != 120 { // median of 120, 60, 240
		t.Errorf("mttr = %v", tot.MTTR)
	}
	if len(r.ByAnalyst) != 2 || r.ByAnalyst[0].Label != "ayse" || r.ByAnalyst[0].Closed != 2 {
		t.Errorf("analysts are grouped case-insensitively: %+v", r.ByAnalyst)
	}
	if r.BySev[0].Label != "Critical" || r.BySource[0].Label == "" {
		t.Errorf("order/labels: %+v %+v", r.BySev, r.BySource)
	}
	if len(r.Daily) != 7 || r.Daily[6].Closed != 2 || r.Daily[5].Closed != 1 {
		t.Errorf("daily: %+v", r.Daily)
	}
	// the period is whole calendar days and matches the daily chart
	if r.From != "2026-12-06T00:00:00Z" || r.Daily[0].Date != "2026-12-06" {
		t.Errorf("period %s, first day %s", r.From, r.Daily[0].Date)
	}
	sum := 0
	for _, d := range r.Daily {
		sum += d.Closed
	}
	if sum != r.Total.Closed {
		t.Errorf("daily total %d != closed %d", sum, r.Total.Closed)
	}
	if c := cells("=cmd()", "ok", "-1", "@x"); c[0] != "'=cmd()" || c[1] != "ok" || c[2] != "'-1" || c[3] != "'@x" {
		t.Errorf("csv injection guard: %q", c)
	}
}

func TestNameKey(t *testing.T) {
	if nameKey("Gülşen  Ada ÖZTÜRK") != nameKey(" Gulsen Ada Ozturk") || nameKey("İsmail Işık") != "ismail isik" {
		t.Fatalf("%q %q", nameKey("Gülşen  Ada ÖZTÜRK"), nameKey("İsmail Işık"))
	}
}
