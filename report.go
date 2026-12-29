package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Report summarises records that left the open list in a period (from resolved.jsonl, which
// keeps 30 days). Times are in minutes.
//
//	MTTA  first seen -> taken in this console. A console close without a take counts as the
//	      acknowledgement; source closes without a take have no MTTA.
//	MTTR  first seen -> closed (here or in the source).
type Report struct {
	Days      int         `json:"days"`
	From      string      `json:"from"`
	To        string      `json:"to"`
	Total     ReportRow   `json:"total"`
	BySev     []ReportRow `json:"by_severity"`
	BySource  []ReportRow `json:"by_source"`
	ByAnalyst []ReportRow `json:"by_analyst"`
	Daily     []ReportDay `json:"daily"`
	OpenNow   int         `json:"open_now"`
	Breached  int         `json:"breached_now"`
}

type ReportRow struct {
	Key        string   `json:"key"`
	Label      string   `json:"label"`
	Closed     int      `json:"closed"`
	ViaConsole int      `json:"via_console"`
	SLAKnown   int      `json:"sla_known"`
	SLAMet     int      `json:"sla_met"`
	MTTA       *float64 `json:"mtta,omitempty"`
	MTTR       *float64 `json:"mttr,omitempty"`
	MTTR90     *float64 `json:"mttr_p90,omitempty"`
	ta, tr     []float64
}

type ReportDay struct {
	Date    string `json:"date"`
	Closed  int    `json:"closed"`
	Console int    `json:"console"`
}

var sevNames = []string{"Info", "Low", "Medium", "High", "Critical"}

func buildReport(list []Resolved, now time.Time, days int, labels map[string]string, loc *time.Location) Report {
	// whole calendar days: today and the days-1 before it, so the period matches the daily chart
	n := now.In(loc)
	from := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -(days - 1))
	rep := Report{Days: days, From: from.UTC().Format(time.RFC3339), To: now.UTC().Format(time.RFC3339)}
	rep.Total = ReportRow{Key: "total", Label: "All records"}
	sev, src, an := map[string]*ReportRow{}, map[string]*ReportRow{}, map[string]*ReportRow{}
	spell := map[string]map[string]int{} // analyst name key -> spellings seen
	get := func(m map[string]*ReportRow, k, l string) *ReportRow {
		if r := m[k]; r != nil {
			return r
		}
		m[k] = &ReportRow{Key: k, Label: l}
		return m[k]
	}
	day := map[string]*ReportDay{}
	for d := 0; d < days; d++ {
		k := now.In(loc).AddDate(0, 0, -d).Format("2006-01-02")
		day[k] = &ReportDay{Date: k}
	}
	for _, r := range list {
		ct, err := time.Parse(time.RFC3339, r.ClosedAt)
		if err != nil || ct.Before(from) || ct.After(now) {
			continue
		}
		var ta, tr float64 = -1, -1
		if fs, err := time.Parse(time.RFC3339, r.FirstSeen); err == nil {
			if d := ct.Sub(fs); d >= 0 {
				tr = d.Minutes()
			}
			ack := r.TakenAt
			if ack == "" && r.Via == "console" {
				ack = r.ClosedAt
			}
			if at, err := time.Parse(time.RFC3339, ack); err == nil && !at.Before(fs) {
				ta = at.Sub(fs).Minutes()
			}
		}
		who := r.By
		if who == "" {
			who = "(no owner)"
		}
		rank := min(max(r.SevRank, 0), 4)
		srcLabel := labels[r.Source]
		if srcLabel == "" {
			srcLabel = r.Source
		}
		k := nameKey(who)
		if spell[k] == nil {
			spell[k] = map[string]int{}
		}
		spell[k][who]++
		for _, row := range []*ReportRow{&rep.Total, get(sev, strconv.Itoa(rank), sevNames[rank]), get(src, r.Source, srcLabel), get(an, nameKey(who), who)} {
			row.Closed++
			if r.Via == "console" {
				row.ViaConsole++
			}
			if r.SLAMet != nil {
				row.SLAKnown++
				if *r.SLAMet {
					row.SLAMet++
				}
			}
			if ta >= 0 {
				row.ta = append(row.ta, ta)
			}
			if tr >= 0 {
				row.tr = append(row.tr, tr)
			}
		}
		if d := day[ct.In(loc).Format("2006-01-02")]; d != nil {
			d.Closed++
			if r.Via == "console" {
				d.Console++
			}
		}
	}
	fin := func(r *ReportRow) ReportRow {
		r.MTTA, r.MTTR, r.MTTR90 = pct(r.ta, .5), pct(r.tr, .5), pct(r.tr, .9)
		return *r
	}
	rep.Total = fin(&rep.Total)
	for i := 4; i >= 0; i-- {
		if r := sev[strconv.Itoa(i)]; r != nil {
			rep.BySev = append(rep.BySev, fin(r))
		}
	}
	list2 := func(m map[string]*ReportRow) []ReportRow {
		out := []ReportRow{}
		for _, r := range m {
			out = append(out, fin(r))
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Closed != out[j].Closed {
				return out[i].Closed > out[j].Closed
			}
			return out[i].Label < out[j].Label
		})
		return out
	}
	// one row per person: show the spelling used most ("Gülşen" and SentinelOne's "Gulsen")
	for k, r := range an {
		best, n := r.Label, -1
		for w, c := range spell[k] {
			if c > n || (c == n && w > best) {
				best, n = w, c
			}
		}
		r.Label = best
	}
	rep.BySource, rep.ByAnalyst = list2(src), list2(an)
	for d := days - 1; d >= 0; d-- {
		rep.Daily = append(rep.Daily, *day[now.In(loc).AddDate(0, 0, -d).Format("2006-01-02")])
	}
	if rep.BySev == nil {
		rep.BySev = []ReportRow{}
	}
	return rep
}

// pct is the q-quantile (nearest rank) of v in minutes, nil when v is empty.
func pct(v []float64, q float64) *float64 {
	if len(v) == 0 {
		return nil
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	var x float64
	if q == .5 && len(s)%2 == 0 {
		x = (s[len(s)/2-1] + s[len(s)/2]) / 2
	} else {
		i := int(float64(len(s))*q+.999999) - 1
		x = s[min(max(i, 0), len(s)-1)]
	}
	x = float64(int(x*10+.5)) / 10
	return &x
}

func (s *server) reportFor(r *http.Request) (Report, int) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	days = min(max(days, 1), 30)
	if days == 1 && r.URL.Query().Get("days") == "" {
		days = 7
	}
	states, open := s.hub.snapshot()
	labels := map[string]string{}
	for _, st := range states {
		labels[st.Key] = st.Label
	}
	now := time.Now()
	rep := buildReport(s.hub.resolvedSince(now.AddDate(0, 0, -days-1)), now, days, labels, time.Local)
	open = s.hub.real(open)
	rep.OpenNow = len(open)
	for _, a := range open {
		if breached(a, now) {
			rep.Breached++
		}
	}
	return rep, days
}

func (s *server) report(w http.ResponseWriter, r *http.Request) {
	rep, _ := s.reportFor(r)
	writeJSON(w, 200, rep)
}

// reportCSV: the summary tables, or with records=1 one row per closed record.
func (s *server) reportCSV(w http.ResponseWriter, r *http.Request) {
	rep, days := s.reportFor(r)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	name := fmt.Sprintf("soc-report-%dd-%s", days, time.Now().Format("2006-01-02"))
	cw := csv.NewWriter(w)
	num := func(p *float64) string {
		if p == nil {
			return ""
		}
		return strconv.FormatFloat(*p, 'f', 1, 64)
	}
	if r.URL.Query().Get("records") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`-records.csv"`)
		w.Write([]byte("\xef\xbb\xbf"))
		cw.Write([]string{"closed_at", "via", "by", "source", "id", "title", "severity", "first_seen", "taken_at", "sla_met"})
		from, _ := time.Parse(time.RFC3339, rep.From)
		for _, x := range s.hub.resolvedSince(from) {
			met := ""
			if x.SLAMet != nil {
				met = strconv.FormatBool(*x.SLAMet)
			}
			cw.Write(cells(x.ClosedAt, x.Via, x.By, x.Source, x.ID, x.Title, x.Severity, x.FirstSeen, x.TakenAt, met))
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	w.Write([]byte("\xef\xbb\xbf"))
	cw.Write([]string{"group", "name", "closed", "closed_in_console", "sla_known", "sla_met", "sla_met_pct", "mtta_median_min", "mttr_median_min", "mttr_p90_min"})
	row := func(g string, x ReportRow) {
		p := ""
		if x.SLAKnown > 0 {
			p = strconv.FormatFloat(100*float64(x.SLAMet)/float64(x.SLAKnown), 'f', 1, 64)
		}
		cw.Write(cells(g, x.Label, strconv.Itoa(x.Closed), strconv.Itoa(x.ViaConsole), strconv.Itoa(x.SLAKnown), strconv.Itoa(x.SLAMet), p, num(x.MTTA), num(x.MTTR), num(x.MTTR90)))
	}
	row("total", rep.Total)
	for _, x := range rep.BySev {
		row("severity", x)
	}
	for _, x := range rep.BySource {
		row("source", x)
	}
	for _, x := range rep.ByAnalyst {
		row("analyst", x)
	}
	cw.Flush()
}

// cells neutralises spreadsheet formulas (CSV injection): titles and names come from the sources.
func cells(v ...string) []string {
	for i, s := range v {
		if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
			v[i] = "'" + s
		}
	}
	return v
}

// nameKey compares analyst names without case, accents or extra spaces, so the same person
// written as "Gülşen" in the console and "Gulsen" in SentinelOne is counted once.
func nameKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.Join(strings.Fields(s), " ")) {
		if r == '\u0307' { // the dot ToLower leaves after "İ"
			continue
		}
		if f, ok := foldMap[r]; ok {
			r = f
		}
		b.WriteRune(r)
	}
	return b.String()
}

var foldMap = map[rune]rune{
	'ç': 'c', 'ğ': 'g', 'ı': 'i', 'ö': 'o', 'ş': 's', 'ü': 'u',
	'á': 'a', 'à': 'a', 'â': 'a', 'ä': 'a', 'ã': 'a', 'å': 'a', 'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
	'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i', 'ó': 'o', 'ò': 'o', 'ô': 'o', 'õ': 'o', 'ú': 'u', 'ù': 'u', 'û': 'u',
	'ñ': 'n', 'ý': 'y', 'ÿ': 'y',
}
