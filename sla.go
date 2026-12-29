package main

import (
	"fmt"
	"strings"
	"time"

	"pyramid/sources"
)

// SLARule gives, in minutes from first seen, when a record must be taken and when it must be
// closed. 0 means no deadline for that stage.
type SLARule struct {
	Take  int `json:"take"`
	Close int `json:"close"`
}

// SLAConfig maps a severity (critical, high, medium, low, info) to its rule.
type SLAConfig map[string]SLARule

// defaultSLA applies when config.json has no "sla" key. "sla": {} turns SLAs off.
func defaultSLA() SLAConfig {
	return SLAConfig{
		"critical": {Take: 15, Close: 240},
		"high":     {Take: 60, Close: 1440},
		"medium":   {Take: 480, Close: 4320},
	}
}

func (c SLAConfig) validate() error {
	for k, r := range c {
		if !validSev(k) {
			return fmt.Errorf("sla: unknown severity %q (use critical, high, medium, low or info)", k)
		}
		if r.Take < 0 || r.Close < 0 || (r.Take > 0 && r.Close > 0 && r.Close < r.Take) {
			return fmt.Errorf("sla.%s: take and close are minutes >= 0, and close must not be before take", k)
		}
	}
	return nil
}

var sevRanks = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

func validSev(s string) bool { _, ok := sevRanks[strings.ToLower(s)]; return ok }

// sevRank parses a severity name; def is returned for "".
func sevRank(s string, def int) int {
	if r, ok := sevRanks[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return def
}

// slaFor returns the current deadline of a record: "take" while it has no owner, then "close".
func (c SLAConfig) slaFor(a sources.Alert) *sources.SLA {
	r, ok := c[a.Severity]
	if !ok {
		return nil
	}
	start, err := time.Parse(time.RFC3339, a.FirstSeen)
	if err != nil {
		if start, err = time.Parse(time.RFC3339, a.LastSeen); err != nil {
			return nil
		}
	}
	stage, mins := "take", r.Take
	if a.Owner != nil || mins == 0 {
		stage, mins = "close", r.Close
	}
	if mins == 0 {
		return nil
	}
	return &sources.SLA{Stage: stage, Due: start.Add(time.Duration(mins) * time.Minute).UTC().Format(time.RFC3339), Window: mins}
}

func breached(a sources.Alert, now time.Time) bool {
	if a.SLA == nil {
		return false
	}
	due, err := time.Parse(time.RFC3339, a.SLA.Due)
	return err == nil && now.After(due)
}

// checkSLA sends a webhook for each record whose deadline passed since the last check. Breaches
// that already exist when a source is first seen are recorded silently, so a restart does not
// re-announce them.
func (h *Hub) checkSLA() {
	if len(h.sla) == 0 {
		return
	}
	states, all := h.snapshot()
	now := time.Now()
	h.slaMu.Lock()
	live := map[string]bool{}
	var fresh []sources.Alert
	for _, a := range all {
		if !breached(a, now) {
			continue
		}
		k := a.UID + "|" + a.SLA.Stage
		live[k] = true
		if h.slaSeen[k] {
			continue
		}
		h.slaSeen[k] = true
		if h.slaPrimed[a.Source] {
			fresh = append(fresh, a)
		}
	}
	for k := range h.slaSeen {
		if !live[k] {
			delete(h.slaSeen, k)
		}
	}
	for _, s := range states {
		if s.OK != nil && *s.OK {
			h.slaPrimed[s.Key] = true
		}
	}
	h.slaMu.Unlock()
	if len(fresh) > 0 && h.notifier != nil {
		h.notifier.send(Event{Kind: "sla", Alerts: fresh})
	}
}

func (h *Hub) slaLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		h.checkSLA()
	}
}
