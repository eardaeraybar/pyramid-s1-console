package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pyramid/sources"
)

type SlotState struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	OK         *bool  `json:"ok"`
	Error      string `json:"error,omitempty"`
	LastPoll   string `json:"last_poll,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Count      int    `json:"count"`
	Actions    bool   `json:"actions"`
	Endpoint   string `json:"endpoint"`
	Interval   int64  `json:"interval"`
	// Truncated lists the parts of the last poll that hit a limit: open records may be missing.
	Truncated []string `json:"truncated,omitempty"`
	// Backlog: the truncation notes of test sites (config test_sites). Their records are hidden
	// from the main views anyway, so hitting the limit there is expected and not a warning.
	Backlog []string `json:"backlog,omitempty"`
	// Perms: what the token may do, as the source reports it (checked hourly; nil = not supported).
	Perms *sources.Perms `json:"perms,omitempty"`
	// Sites the source lists, also those with no open record.
	Sites []string `json:"sites,omitempty"`
	// AutoClose: the last automatic close pass (auto_close in the source config).
	AutoClose *AutoCloseState `json:"auto_close,omitempty"`
}

type AutoCloseState struct {
	LastRun string   `json:"last_run"`
	Closed  int      `json:"closed"` // in the last pass
	Failed  int      `json:"failed"` // in the last pass
	Total   int      `json:"total"`  // since the console started
	Errors  []string `json:"errors,omitempty"`
	Paused  string   `json:"paused_until,omitempty"`
}

type slot struct {
	src    sources.Source
	mu     sync.RWMutex
	st     SlotState
	alerts []sources.Alert
	wake   chan struct{}

	complete   bool            // last successful poll was not truncated (except the sites in incomplete)
	incomplete map[string]bool // sites truncated in the last poll (see ListResult.IncompleteSites)
	ready      bool            // first successful poll done (for new-record detection)
	seen       map[string]bool // uids of the previous successful poll
	permsAt    time.Time       // last permission check
	backfillAt time.Time       // last backfill try (see backfill)
	acPause    time.Time       // auto-close paused until (after a pass that closed nothing)
}

type Hub struct {
	slots     []*slot
	interval  atomic.Int64 // saniye
	version   atomic.Int64
	demo      bool
	auditPath string
	auditMu   sync.Mutex
	auditMem  []map[string]any // newest last, capped

	claimPath string // "" = memory only (demo)
	claimMu   sync.Mutex
	claims    map[string]sources.Owner // uid -> analyst working on it

	sla       SLAConfig
	slaMu     sync.Mutex
	slaSeen   map[string]bool // uid|stage already breached
	slaPrimed map[string]bool // source key -> breaches already recorded once
	notifier  *Notifier       // nil = no webhooks

	resolvedPath  string
	coveredPath   string               // "" = memory only
	covered       map[string]time.Time // source key -> history complete up to (guarded by resolvedMu)
	resolvedMu    sync.Mutex
	resolved      []Resolved           // oldest first, last 30 days
	consoleClosed map[string]time.Time // uid -> closed here recently (not a source close)
	testSites     map[string]bool      // nameKey(site) of config test_sites
}

// autoClose runs the source's automatic close (auto_close) and returns the records still open.
// One audit line is written per pass, not per record: a pass can close a thousand records.
func (h *Hub) autoClose(ctx context.Context, s *slot, alerts []sources.Alert) []sources.Alert {
	ac, ok := s.src.(sources.AutoCloser)
	if !ok || !s.src.ActionsEnabled() || time.Now().Before(s.acPause) {
		return alerts
	}
	run := ac.AutoClose(ctx, alerts)
	n := max(run.Count, len(run.Closed))
	if n+run.Failed == 0 && len(run.Errors) == 0 {
		return alerts
	}
	s.mu.Lock()
	cp := AutoCloseState{}
	if s.st.AutoClose != nil {
		cp = *s.st.AutoClose
	}
	cp.LastRun, cp.Closed, cp.Failed, cp.Paused = time.Now().UTC().Format(time.RFC3339), n, run.Failed, ""
	cp.Errors = append(append([]string{}, run.Errors...), run.Warnings...)
	cp.Total += n
	if n == 0 && len(run.Errors) > 0 {
		// nothing worked: do not hammer the source every poll
		s.acPause = time.Now().Add(10 * time.Minute)
		cp.Paused = s.acPause.UTC().Format(time.RFC3339)
	}
	s.st.AutoClose = &cp
	s.mu.Unlock()
	h.audit(map[string]any{
		"action": "auto-close", "analyst": "Pyramid", "source": s.src.Key(), "client": "auto",
		"title": fmt.Sprintf("auto-closed %d records", n), "closed": n, "failed": run.Failed,
		"ok": run.Failed == 0 && len(run.Errors) == 0, "error": strings.Join(run.Errors, "; "), "warning": strings.Join(run.Warnings, "; "),
	})
	done := map[string]bool{}
	now := time.Now()
	h.resolvedMu.Lock()
	for _, u := range run.Closed {
		done[u] = true
		h.consoleClosed[u] = now // not a "closed in the source" record for the history either
	}
	h.resolvedMu.Unlock()
	out := alerts[:0:0]
	for _, a := range alerts {
		if !done[a.UID] {
			out = append(out, a)
		}
	}
	return out
}

func (h *Hub) setTestSites(names []string) {
	h.testSites = map[string]bool{}
	for _, n := range names {
		if k := nameKey(n); k != "" {
			h.testSites[k] = true
		}
	}
}

// splitTruncated moves the truncation notes of test sites ("Site: ...", see ListResult.IncompleteSites)
// out of the warnings into the backlog.
func (h *Hub) splitTruncated(res sources.ListResult) (warn, backlog []string) {
	for _, t := range res.Truncated {
		test := false
		for _, site := range res.IncompleteSites {
			if h.testSites[nameKey(site)] && strings.HasPrefix(t, site+": ") {
				test = true
				break
			}
		}
		if test {
			backlog = append(backlog, t)
		} else {
			warn = append(warn, t)
		}
	}
	return warn, backlog
}

func (h *Hub) isTest(a sources.Alert) bool { return a.Site != "" && h.testSites[nameKey(a.Site)] }

// real drops test-site records (see Config.TestSites).
func (h *Hub) real(list []sources.Alert) []sources.Alert {
	if len(h.testSites) == 0 {
		return list
	}
	out := list[:0:0]
	for _, a := range list {
		if !h.isTest(a) {
			out = append(out, a)
		}
	}
	return out
}

const auditKeep = 1000 // newest records kept in memory and shown on the Audit log page

func newHub(srcs []sources.Source, interval int, demo bool, audit, claims string) *Hub {
	h := &Hub{demo: demo, auditPath: audit, claimPath: claims, claims: map[string]sources.Owner{},
		slaSeen: map[string]bool{}, slaPrimed: map[string]bool{}, consoleClosed: map[string]time.Time{}}
	h.interval.Store(int64(clampInterval(interval)))
	for _, s := range srcs {
		h.slots = append(h.slots, &slot{
			src:  s,
			st:   SlotState{Key: s.Key(), Label: s.Label(), Actions: s.ActionsEnabled(), Endpoint: s.Endpoint()},
			wake: make(chan struct{}, 1),
		})
	}
	h.loadAudit()
	h.loadClaims()
	return h
}

func clampInterval(s int) int {
	if s <= 0 {
		return 30
	}
	return max(5, min(s, 3600))
}

func (h *Hub) start() {
	for _, s := range h.slots {
		go h.loop(s)
	}
	go h.slaLoop()
}

func (h *Hub) loop(s *slot) {
	for {
		h.poll(s)
		t := time.NewTimer(time.Duration(h.interval.Load()) * time.Second)
		select {
		case <-t.C:
		case <-s.wake:
			t.Stop()
		}
	}
}

func (h *Hub) poll(s *slot) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t0 := time.Now()
	res, err := s.src.List(ctx)
	if err == nil {
		res.Alerts = h.autoClose(ctx, s, res.Alerts)
	}
	alerts := res.Alerts
	// a poll whose truncation the source pins to some sites is complete for every other site
	complete := err == nil && (len(res.Truncated) == 0 || res.IncompleteSites != nil)
	inc := map[string]bool{}
	for _, x := range res.IncompleteSites {
		inc[x] = true
	}
	var gone, arrived []sources.Alert
	s.mu.Lock()
	ok := err == nil
	s.st.OK = &ok
	if err != nil {
		s.st.Error = err.Error() // keep the last good data on screen
		fmt.Fprintf(os.Stderr, "[%s] %v\n", s.st.Label, err)
	} else {
		s.st.Error = ""
		for i := range alerts {
			sources.Normalize(&alerts[i])
		}
		if complete && s.complete {
			live := make(map[string]bool, len(alerts))
			for _, a := range alerts {
				live[a.UID] = true
			}
			for _, a := range s.alerts {
				if !live[a.UID] && !inc[a.Site] && !s.incomplete[a.Site] {
					gone = append(gone, a)
				}
			}
		}
		arrived = s.newArrivals(alerts)
		s.alerts = alerts
		s.complete, s.incomplete = complete, inc
		s.st.Count = len(alerts)
		s.st.Truncated, s.st.Backlog = h.splitTruncated(res)
		s.st.Sites = res.Sites
	}
	s.st.LastPoll = time.Now().UTC().Format(time.RFC3339)
	s.st.DurationMs = time.Since(t0).Milliseconds()
	s.mu.Unlock()
	if pc, ok := s.src.(sources.PermChecker); ok && err == nil {
		s.mu.RLock()
		due := time.Since(s.permsAt) > time.Hour || (s.st.Perms != nil && s.st.Perms.Error != "" && time.Since(s.permsAt) > 5*time.Minute)
		s.mu.RUnlock()
		if due {
			p := pc.Perms(ctx)
			s.mu.Lock()
			s.st.Perms, s.permsAt = &p, time.Now()
			s.mu.Unlock()
		}
	}
	if err == nil {
		h.backfill(s, t0)
	}
	h.recordGone(gone) // before pruneClaims, so the owner is still known
	arrived = h.real(arrived)
	if complete && len(inc) == 0 {
		h.pruneClaims(s.src.Key(), alerts)
	}
	h.version.Add(1)
	if len(arrived) > 0 && h.notifier != nil {
		h.decorate(arrived)
		// an overdue arrival is announced once, in the "new" message
		now := time.Now()
		h.slaMu.Lock()
		for _, a := range arrived {
			if breached(a, now) && h.notifier.coversAsNew(a) {
				h.slaSeen[a.UID+"|"+a.SLA.Stage] = true
			}
		}
		h.slaMu.Unlock()
		h.notifier.send(Event{Kind: "new", Alerts: arrived})
	}
	h.checkSLA()
}

// recordGone stores records that left the open list in the source system.
func (h *Hub) recordGone(gone []sources.Alert) {
	now := time.Now()
	h.resolvedMu.Lock()
	for u, t := range h.consoleClosed {
		if now.Sub(t) > 15*time.Minute {
			delete(h.consoleClosed, u)
		}
	}
	var keep []sources.Alert
	for _, a := range gone {
		if _, ok := h.consoleClosed[a.UID]; !ok {
			keep = append(keep, a)
		}
	}
	h.resolvedMu.Unlock()
	if len(keep) == 0 {
		return
	}
	h.decorate(keep)
	out := make([]Resolved, 0, len(keep))
	for _, a := range keep {
		out = append(out, h.toResolved(a, "source", "", now))
	}
	h.addResolved(out)
}

// recordClosed stores records closed from this console. items must be decorated.
func (h *Hub) recordClosed(items []sources.Alert, analyst string) {
	now := time.Now()
	h.resolvedMu.Lock()
	for _, a := range items {
		h.consoleClosed[a.UID] = now
	}
	h.resolvedMu.Unlock()
	out := make([]Resolved, 0, len(items))
	for _, a := range items {
		out = append(out, h.toResolved(a, "console", analyst, now))
	}
	h.addResolved(out)
}

// claimGrace is how long a console claim on a record with a source assignee survives a
// different (or no) assignee: Assign→Me claims first and sets the S1 assignee just after,
// and the next poll may still carry the old assignee.
const claimGrace = 10 * time.Minute

// hasAssignee reports whether the record's owner is kept by the source itself: SentinelOne
// unified alerts, and legacy threats that have a unified alert.
func hasAssignee(a *sources.Alert) bool {
	if a.Source != "sentinelone" {
		return false
	}
	u, _ := a.Extra["unified"].(string)
	id, _ := a.Extra["uam_id"].(string)
	return u == "true" || id != ""
}

// decorate sets each record's owner and SLA deadline. Where the source keeps an assignee
// (hasAssignee) the owner is that assignee, or nobody; a console claim by the same person only
// adds when it was taken (for MTTA), and a claim the source has moved away from is dropped.
// Elsewhere the owner is the console claim, else the source's assigned_to.
func (h *Hub) decorate(list []sources.Alert) {
	now := time.Now()
	dropped := false
	h.claimMu.Lock()
	for i := range list {
		a := &list[i]
		a.Owner = nil
		w, _ := a.Extra["assigned_to"].(string)
		o, claimed := h.claims[a.UID]
		if !hasAssignee(a) {
			if claimed {
				a.Owner = &o
			} else if w != "" {
				a.Owner = &sources.Owner{Who: w, External: true}
			}
			continue
		}
		if claimed && w != "" && nameKey(o.Who) == nameKey(w) {
			a.Owner = &sources.Owner{Who: w, At: o.At}
			continue
		}
		if w != "" {
			a.Owner = &sources.Owner{Who: w, External: true}
		}
		if claimed {
			if at, err := time.Parse(time.RFC3339, o.At); err != nil || now.Sub(at) > claimGrace {
				delete(h.claims, a.UID)
				dropped = true
			}
		}
	}
	if dropped {
		h.saveClaims()
	}
	h.claimMu.Unlock()
	for i := range list {
		list[i].Test = h.isTest(list[i])
		if list[i].Test {
			list[i].SLA = nil
		} else {
			list[i].SLA = h.sla.slaFor(list[i])
		}
	}
}

func (s *slot) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (h *Hub) wakeAll() {
	for _, s := range h.slots {
		s.poke()
	}
}

func (h *Hub) snapshot() ([]SlotState, []sources.Alert) {
	var st []SlotState
	var all []sources.Alert
	iv := h.interval.Load()
	for _, s := range h.slots {
		s.mu.RLock()
		ss := s.st
		ss.Interval = iv
		st = append(st, ss)
		all = append(all, s.alerts...)
		s.mu.RUnlock()
	}
	h.decorate(all)
	sort.SliceStable(all, func(i, j int) bool { return all[i].LastSeen > all[j].LastSeen })
	return st, all
}

func (h *Hub) slotOf(key string) *slot {
	for _, s := range h.slots {
		if s.src.Key() == key {
			return s
		}
	}
	return nil
}

func (h *Hub) find(uid string) (*slot, sources.Alert, bool) {
	for _, s := range h.slots {
		s.mu.RLock()
		for _, a := range s.alerts {
			if a.UID == uid {
				s.mu.RUnlock()
				return s, a, true
			}
		}
		s.mu.RUnlock()
	}
	return nil, sources.Alert{}, false
}

func (h *Hub) remove(s *slot, uids map[string]bool) {
	s.mu.Lock()
	kept := make([]sources.Alert, 0, len(s.alerts))
	for _, a := range s.alerts {
		if !uids[a.UID] {
			kept = append(kept, a)
		}
	}
	s.alerts = kept
	s.st.Count = len(kept)
	s.mu.Unlock()
	h.version.Add(1)
}

// audit appends actions such as close as JSON lines to the audit file.
func (h *Hub) audit(rec map[string]any) {
	rec["time"] = time.Now().Format(time.RFC3339)
	b, _ := json.Marshal(rec)
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	h.auditMem = append(h.auditMem, rec)
	if len(h.auditMem) > auditKeep {
		h.auditMem = h.auditMem[len(h.auditMem)-auditKeep:]
	}
	if h.auditPath == "" {
		return
	}
	if fi, err := os.Stat(h.auditPath); err == nil && fi.Size()+int64(len(b)) > auditMaxBytes {
		rotateAudit(h.auditPath)
	}
	f, err := os.OpenFile(h.auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit log: write failed: %v\n", err)
		return
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

// The audit file is rotated by size: audit.log -> audit.log.1 -> ... -> audit.log.5, the oldest
// dropped. At most about 60 MB is kept, which is years of normal use.
const (
	auditMaxBytes = 10 << 20
	auditFiles    = 5
)

func rotateAudit(path string) {
	os.Remove(fmt.Sprintf("%s.%d", path, auditFiles))
	for i := auditFiles - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", path, i), fmt.Sprintf("%s.%d", path, i+1))
	}
	if err := os.Rename(path, path+".1"); err != nil {
		fmt.Fprintf(os.Stderr, "audit log: rotate failed: %v\n", err)
	}
}

// loadAudit reads the tail of the audit file so the Audit log page survives restarts.
func (h *Hub) loadAudit() {
	if h.auditPath == "" {
		return
	}
	b, err := os.ReadFile(h.auditPath)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > auditKeep {
		lines = lines[len(lines)-auditKeep:]
	}
	for _, l := range lines {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			h.auditMem = append(h.auditMem, m)
		}
	}
}

// auditList returns audit records, newest first.
func (h *Hub) auditList(limit int) []map[string]any {
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	out := make([]map[string]any, 0, min(limit, len(h.auditMem)))
	for i := len(h.auditMem) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, h.auditMem[i])
	}
	return out
}

// ---- claims: who is working on which record ----

func (h *Hub) loadClaims() {
	if h.claimPath == "" {
		return
	}
	b, err := os.ReadFile(h.claimPath)
	if err != nil {
		return
	}
	if err := json.Unmarshal(b, &h.claims); err != nil {
		fmt.Fprintf(os.Stderr, "claims: cannot read %s: %v\n", h.claimPath, err)
		h.claims = map[string]sources.Owner{}
	}
}

// saveClaims writes the claims file atomically. Caller holds claimMu.
func (h *Hub) saveClaims() {
	if h.claimPath == "" {
		return
	}
	b, _ := json.MarshalIndent(h.claims, "", " ")
	tmp := h.claimPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "claims: write failed: %v\n", err)
		return
	}
	if err := os.Rename(tmp, h.claimPath); err != nil {
		fmt.Fprintf(os.Stderr, "claims: write failed: %v\n", err)
	}
}

func (h *Hub) setClaims(uids []string, o *sources.Owner) {
	h.claimMu.Lock()
	for _, u := range uids {
		if o == nil {
			delete(h.claims, u)
		} else {
			h.claims[u] = *o
		}
	}
	h.saveClaims()
	h.claimMu.Unlock()
	h.version.Add(1)
}

// pruneClaims forgets claims on records of this source that are no longer open.
// Only called after a complete (not truncated) poll.
func (h *Hub) pruneClaims(key string, open []sources.Alert) {
	live := make(map[string]bool, len(open))
	for _, a := range open {
		live[a.UID] = true
	}
	h.claimMu.Lock()
	defer h.claimMu.Unlock()
	changed := false
	for u := range h.claims {
		if strings.HasPrefix(u, key+":") && !live[u] {
			delete(h.claims, u)
			changed = true
		}
	}
	if changed {
		h.saveClaims()
	}
}
