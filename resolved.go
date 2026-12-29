package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"pyramid/sources"
)

// Resolved is a record that left the open list: closed from this console, or closed (or otherwise
// no longer open) in the source system. Source closes are seen by comparing two complete polls,
// so their time is accurate to one polling interval; time the console was not running is filled in
// from the source at the next start (see backfill.go).
type Resolved struct {
	UID       string `json:"uid"`
	Source    string `json:"source"`
	ID        string `json:"id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	SevRank   int    `json:"sev_rank"`
	FirstSeen string `json:"first_seen,omitempty"`
	ClosedAt  string `json:"closed_at"`
	Via       string `json:"via"`                // console | source
	By        string `json:"by,omitempty"`       // analyst who closed it here, or the owner when it went away
	TakenAt   string `json:"taken_at,omitempty"` // when it was taken in this console, if it was
	SLAMet    *bool  `json:"sla_met,omitempty"`
	Site      string `json:"site,omitempty"` // for test_sites, see resolvedSince
}

const resolvedKeep = 30 * 24 * time.Hour

func (h *Hub) loadResolved() {
	if h.resolvedPath == "" {
		return
	}
	b, err := os.ReadFile(h.resolvedPath)
	if err != nil {
		return
	}
	cut := time.Now().Add(-resolvedKeep)
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r Resolved
		if json.Unmarshal([]byte(l), &r) != nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, r.ClosedAt); err == nil && t.After(cut) {
			h.resolved = append(h.resolved, r)
		}
	}
	h.compactResolved()
}

// compactResolved rewrites the file without entries older than 30 days. Caller holds resolvedMu
// (or runs before the hub starts).
func (h *Hub) compactResolved() {
	if h.resolvedPath == "" {
		return
	}
	var b strings.Builder
	for _, r := range h.resolved {
		j, _ := json.Marshal(r)
		b.Write(j)
		b.WriteByte('\n')
	}
	tmp := h.resolvedPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err == nil {
		os.Rename(tmp, h.resolvedPath)
	}
}

// addResolved appends to the history. Test-site records (see Config.TestSites) are not kept: a
// breach-and-attack simulation closes thousands a day and no report uses them.
func (h *Hub) addResolved(all []Resolved) {
	list := all[:0:0]
	for _, r := range all {
		if r.Site == "" || !h.testSites[nameKey(r.Site)] {
			list = append(list, r)
		}
	}
	if len(list) == 0 {
		return
	}
	h.resolvedMu.Lock()
	defer h.resolvedMu.Unlock()
	h.resolved = append(h.resolved, list...)
	cut := time.Now().Add(-resolvedKeep)
	i := 0
	for i < len(h.resolved) {
		if t, err := time.Parse(time.RFC3339, h.resolved[i].ClosedAt); err == nil && t.After(cut) {
			break
		}
		i++
	}
	if i > 0 {
		h.resolved = h.resolved[i:]
		h.compactResolved()
		return
	}
	if h.resolvedPath == "" {
		return
	}
	f, err := os.OpenFile(h.resolvedPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolved log: write failed: %v\n", err)
		return
	}
	defer f.Close()
	for _, r := range list {
		j, _ := json.Marshal(r)
		f.Write(append(j, '\n'))
	}
}

// resolvedSince returns closes after t, newest first, without test sites: files from
// before addResolved left them out, or before a site was marked as test, still hold some.
func (h *Hub) resolvedSince(t time.Time) []Resolved {
	h.resolvedMu.Lock()
	defer h.resolvedMu.Unlock()
	out := []Resolved{}
	for i := len(h.resolved) - 1; i >= 0; i-- {
		r := h.resolved[i]
		if ct, err := time.Parse(time.RFC3339, r.ClosedAt); err == nil && ct.Before(t) {
			break
		}
		if r.Site != "" && h.testSites[nameKey(r.Site)] {
			continue
		}
		out = append(out, r)
	}
	return out
}

// toResolved builds the record for an alert closed now. a must carry its Owner and SLA
// (as in snapshot) so the owner and whether the close deadline was met are kept.
func (h *Hub) toResolved(a sources.Alert, via, by string, now time.Time) Resolved {
	r := Resolved{UID: a.UID, Source: a.Source, ID: a.ID, Title: a.Title, Severity: a.Severity, SevRank: a.SevRank,
		FirstSeen: a.FirstSeen, ClosedAt: now.UTC().Format(time.RFC3339), Via: via, By: by, Site: a.Site}
	if r.By == "" && a.Owner != nil {
		r.By = a.Owner.Who
	}
	if a.Owner != nil && !a.Owner.External {
		r.TakenAt = a.Owner.At
	}
	if rule, ok := h.sla[a.Severity]; ok && rule.Close > 0 {
		if fs, err := time.Parse(time.RFC3339, a.FirstSeen); err == nil {
			met := !now.After(fs.Add(time.Duration(rule.Close) * time.Minute))
			r.SLAMet = &met
		}
	}
	return r
}
