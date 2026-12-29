package main

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// seedDemoHistory fills the closed-records history with synthetic data so the dashboard and
// reports have something to show in demo mode. Memory only (demo mode writes no files).
func (h *Hub) seedDemoHistory() {
	now := time.Now()
	names := []string{"j.smith", "e.wilson", "m.johnson", "s.miller"}
	titles := []string{"mimikatz.exe", "procdump64.exe", "invoice_2026.pdf.exe", "rclone.exe", "beacon_x64.dll"}
	var list []Resolved
	for i := 0; i < 140; i++ {
		src := "sentinelone"
		rank := []int{4, 3, 3, 2, 2, 2, 1, 1, 0}[rand.IntN(9)]
		closed := now.Add(-time.Duration(rand.Float64()*14*24) * time.Hour)
		ttr := time.Duration((10 + rand.ExpFloat64()*float64(60*(5-rank)*3))) * time.Minute
		fs := closed.Add(-ttr)
		r := Resolved{UID: fmt.Sprintf("%s:hist-%d", src, i), Source: src, ID: fmt.Sprint(5000 + i), Title: titles[rand.IntN(len(titles))],
			Severity: strings.ToLower(sevNames[rank]), SevRank: rank, FirstSeen: fs.UTC().Format(time.RFC3339), ClosedAt: closed.UTC().Format(time.RFC3339), Via: "console"}
		if rand.Float64() < .25 {
			r.Via = "source"
		}
		if r.Via == "console" || rand.Float64() < .5 {
			r.By = names[rand.IntN(len(names))]
			if rand.Float64() < .8 {
				r.TakenAt = fs.Add(time.Duration(rand.Float64() * float64(ttr) / 3)).UTC().Format(time.RFC3339)
			}
		}
		if rule, ok := h.sla[r.Severity]; ok && rule.Close > 0 {
			met := ttr <= time.Duration(rule.Close)*time.Minute
			r.SLAMet = &met
		}
		list = append(list, r)
	}
	// oldest first, as the store expects
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].ClosedAt < list[j-1].ClosedAt; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	h.resolvedMu.Lock()
	h.resolved = append(list, h.resolved...)
	h.resolvedMu.Unlock()
}
