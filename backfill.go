package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"pyramid/sources"
)

// The closed-records history is built by comparing polls, so it misses what was closed while the
// console was not running (or the machine slept). covered.json keeps, per source, the time up to
// which the history is complete; after a longer gap the source is asked what was closed since.
const (
	backfillGap     = 10 * time.Minute // shorter gaps are left to the poll comparison
	backfillOverlap = 2 * time.Minute  // for closes the source had not indexed yet
	backfillRetry   = 5 * time.Minute
)

func (h *Hub) loadCovered() {
	h.covered = map[string]time.Time{}
	if h.coveredPath == "" {
		return
	}
	if b, err := os.ReadFile(h.coveredPath); err == nil {
		if err := json.Unmarshal(b, &h.covered); err != nil {
			fmt.Fprintf(os.Stderr, "history: cannot read %s: %v\n", h.coveredPath, err)
			h.covered = map[string]time.Time{}
		}
	}
}

func (h *Hub) setCovered(key string, t time.Time) {
	h.resolvedMu.Lock()
	defer h.resolvedMu.Unlock()
	if h.covered == nil {
		h.covered = map[string]time.Time{}
	}
	h.covered[key] = t.UTC().Truncate(time.Second)
	if h.coveredPath == "" {
		return
	}
	b, _ := json.Marshal(h.covered)
	tmp := h.coveredPath + ".tmp"
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, h.coveredPath)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "history: write failed: %v\n", err)
	}
}

// backfill runs after a successful poll that started at t0, before the closes that poll shows are
// recorded, so that they get their real time instead of the time of this poll.
func (h *Hub) backfill(s *slot, t0 time.Time) {
	cl, ok := s.src.(sources.ClosedLister)
	if !ok {
		return
	}
	key := s.src.Key()
	h.resolvedMu.Lock()
	from := h.covered[key]
	h.resolvedMu.Unlock()
	if from.IsZero() || t0.Sub(from) <= backfillGap {
		h.setCovered(key, t0)
		return
	}
	if t0.Sub(s.backfillAt) < backfillRetry {
		return // the last try failed; covered stays where it is until one succeeds
	}
	s.backfillAt = t0
	since := from.Add(-backfillOverlap)
	if oldest := t0.Add(-resolvedKeep); since.Before(oldest) {
		since = oldest
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	list, notes, err := cl.ClosedSince(ctx, since, func(site string) bool { return site != "" && h.testSites[nameKey(site)] })
	rec := map[string]any{"action": "backfill", "analyst": "Pyramid", "source": key, "client": "auto", "from": from.Format(time.RFC3339)}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] history: closes since %s could not be read: %v\n", s.src.Label(), from.Format(time.RFC3339), err)
		rec["ok"], rec["error"], rec["title"] = false, err.Error(), "records closed while Pyramid was not running could not be read"
		h.audit(rec)
		return
	}
	n := h.recordMissed(list, t0)
	h.setCovered(key, t0)
	rec["ok"], rec["closed"] = true, n
	rec["title"] = fmt.Sprintf("added %d records closed while Pyramid was not running", n)
	if len(notes) > 0 {
		rec["warning"] = fmt.Sprint(notes)
	}
	h.audit(rec)
}

// recordMissed adds closes that are not in the history yet and returns how many it added.
func (h *Hub) recordMissed(list []sources.ClosedAlert, now time.Time) int {
	h.resolvedMu.Lock()
	have := make(map[string]bool, len(h.resolved))
	for _, r := range h.resolved {
		have[r.ID] = true
	}
	h.resolvedMu.Unlock()
	var out []Resolved
	for _, c := range list {
		ext, _ := c.Extra["external_id"].(string)
		if have[c.ID] || (ext != "" && have[ext]) {
			continue
		}
		have[c.ID] = true
		one := []sources.Alert{c.Alert}
		h.decorate(one)
		at := c.At
		if at.After(now) {
			at = now
		}
		out = append(out, h.toResolved(one[0], "source", "", at))
	}
	h.resolvedMu.Lock()
	defer h.resolvedMu.Unlock()
	for _, r := range out {
		h.consoleClosed[r.UID] = now // this poll must not record it a second time
	}
	if len(out) > 0 {
		// the history is read newest first and expected in order
		h.resolved = append(h.resolved, out...)
		sort.SliceStable(h.resolved, func(i, j int) bool { return h.resolved[i].ClosedAt < h.resolved[j].ClosedAt })
		h.compactResolved()
	}
	return len(out)
}
