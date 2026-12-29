package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"pyramid/sources"
)

type closedSrc struct {
	*fakeSrc
	closed []sources.ClosedAlert
	err    error
	calls  int
	from   time.Time
}

func (c *closedSrc) ClosedSince(_ context.Context, from time.Time, skip func(string) bool) ([]sources.ClosedAlert, []string, error) {
	c.calls++
	c.from = from
	var out []sources.ClosedAlert
	for _, a := range c.closed {
		if !skip(a.Site) {
			out = append(out, a)
		}
	}
	return out, nil, c.err
}

func TestBackfill(t *testing.T) {
	now := time.Now()
	old, missed, bas := al("1", "high", 9*time.Hour), al("2", "high", 5*time.Hour), al("3", "high", 5*time.Hour)
	bas.Site = "Simlab"
	missed.Extra["assigned_to"] = "ayse"
	src := &closedSrc{fakeSrc: &fakeSrc{lists: []sources.ListResult{list()}}, err: errors.New("down"),
		closed: []sources.ClosedAlert{{Alert: old, At: now.Add(-6 * time.Hour)}, {Alert: missed, At: now.Add(-4 * time.Hour)}, {Alert: bas, At: now.Add(-4 * time.Hour)}}}
	dir := t.TempDir()
	start := func() *Hub {
		h := newHub([]sources.Source{src}, 30, true, "", "")
		h.sla = defaultSLA()
		h.setTestSites([]string{"Simlab"})
		h.resolvedPath, h.coveredPath = filepath.Join(dir, "resolved.jsonl"), filepath.Join(dir, "covered.json")
		h.loadResolved()
		h.loadCovered()
		return h
	}
	h := start()
	h.poll(h.slots[0])
	if src.calls != 0 {
		t.Fatal("first run ever: there is no gap to fill")
	}
	h.addResolved([]Resolved{h.toResolved(old, "console", "x", now.Add(-6*time.Hour)), h.toResolved(al("9", "low", time.Hour), "source", "", now)})
	gap := now.Add(-7 * time.Hour)
	h.setCovered("sentinelone", gap)

	h = start() // restarted after 7 hours; the source fails first
	h.poll(h.slots[0])
	h.poll(h.slots[0])
	if src.calls != 1 || h.covered["sentinelone"].Sub(gap).Abs() > time.Second {
		t.Fatalf("calls %d, covered %v: a failed backfill must keep the gap and wait before retrying", src.calls, h.covered)
	}
	src.err = nil
	h = start()
	h.poll(h.slots[0])
	h.poll(h.slots[0])
	if src.calls != 2 || !src.from.Before(gap) {
		t.Fatalf("calls %d from %v", src.calls, src.from)
	}
	r := start().resolvedSince(now.Add(-24 * time.Hour)) // as read back from the file
	if len(r) != 3 || r[0].ID != "9" || r[1].ID != "2" || r[2].ID != "1" {
		t.Fatalf("history %+v, want 9, 2, 1", r)
	}
	if r[1].By != "ayse" || r[1].Via != "source" || r[1].SLAMet == nil || r[1].ClosedAt != now.Add(-4*time.Hour).UTC().Format(time.RFC3339) {
		t.Fatalf("backfilled %+v", r[1])
	}
}

// After a sleep the previous poll is still in memory: the close is recorded once, with its real time.
func TestBackfillAfterSleep(t *testing.T) {
	a := al("1", "high", 5*time.Hour)
	at := time.Now().Add(-2 * time.Hour)
	src := &closedSrc{fakeSrc: &fakeSrc{lists: []sources.ListResult{list(a), list()}}, closed: []sources.ClosedAlert{{Alert: a, At: at}}}
	h := newHub([]sources.Source{src}, 30, true, "", "")
	h.poll(h.slots[0])
	h.setCovered("sentinelone", time.Now().Add(-3*time.Hour))
	h.poll(h.slots[0])
	if len(h.resolved) != 1 || h.resolved[0].ClosedAt != at.UTC().Format(time.RFC3339) {
		t.Fatalf("history %+v", h.resolved)
	}
}
