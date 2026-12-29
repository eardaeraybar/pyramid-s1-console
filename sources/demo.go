package sources

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Demo is a synthetic source for trying the UI (including close) without real systems.
type Demo struct {
	key     string
	mu      sync.Mutex
	alerts  []Alert
	notes   map[string][]any
	seq     int
	fetched map[string]time.Time // uid -> when its file was requested (see FetchFile)
}

type host struct{ name, ip string }

var (
	dHosts = []host{{"ws-acc-014", "10.20.4.14"}, {"srv-file-02", "10.10.1.22"}, {"lt-hr-221", "10.20.8.221"},
		{"srv-sql-07", "10.10.2.7"}, {"ws-dev-103", "10.20.6.103"}, {"dc01", "10.10.0.10"},
		{"lt-mkt-045", "10.20.9.45"}, {"srv-web-03", "10.10.3.3"}}
	dUsers = []string{"j.smith", "m.johnson", "s.miller", "svc_backup", "e.wilson"}
	dS1    = [][2]string{{"mimikatz.exe", "Hacktool"}, {"invoice_2026.pdf.exe", "Trojan"}, {"powershell.exe -enc JABzAD0AJwBo...", "Malware"},
		{"rclone.exe", "PUA"}, {"beacon_x64.dll", "Trojan"}, {"readme_restore.hta", "Ransomware"}, {"procdump64.exe", "Hacktool"}}
)

func pickOne[T any](s []T) T { return s[rand.IntN(len(s))] }

func NewDemo(key string) *Demo {
	d := &Demo{key: key, notes: map[string][]any{}, seq: 1000}
	for range 40 {
		d.push(time.Duration(rand.IntN(60*72)+3) * time.Minute)
	}
	return d
}

func (d *Demo) Key() string          { return d.key }
func (d *Demo) Label() string        { return labels[d.key] }
func (d *Demo) ActionsEnabled() bool { return true }
func (d *Demo) Endpoint() string     { return "demo://" + d.key }

func (d *Demo) List(context.Context) (ListResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if rand.Float64() < 0.3 {
		d.push(0)
	}
	// now and then a record is closed in the "source system"
	if len(d.alerts) > 5 && rand.Float64() < 0.15 {
		i := rand.IntN(len(d.alerts))
		d.alerts = append(d.alerts[:i], d.alerts[i+1:]...)
	}
	return ListResult{Alerts: append([]Alert(nil), d.alerts...)}, nil
}

func (d *Demo) Claim(_ context.Context, items []Alert, req ClaimReq) []CloseResult {
	time.Sleep(300 * time.Millisecond)
	d.mu.Lock()
	defer d.mu.Unlock()
	rm := map[string]bool{}
	for _, a := range items {
		rm[a.UID] = true
	}
	for i := range d.alerts {
		a := &d.alerts[i]
		if !rm[a.UID] {
			continue
		}
		a.Status = "in_progress"
		d.notes[a.UID] = append(d.notes[a.UID], M{"author": req.Analyst, "time": time.Now().UTC().Format(time.RFC3339), "text": claimNote(req)})
	}
	return allOK(items)
}

// Perms: the demo SentinelOne token may do everything.
func (d *Demo) Perms(context.Context) Perms {
	p := Perms{Checked: time.Now().UTC().Format(time.RFC3339)}
	p.Role = "Demo (all sites)"
	for _, x := range [][2]string{{"read", "Read alerts"}, {"note", "Add notes"}, {"assign", "Assign"}, {"claim", "Set In progress (take)"}, {"close", "Close (verdict + resolve)"}} {
		p.Items = append(p.Items, Perm{ID: x[0], Name: x[1], OK: true})
	}
	return p
}

func (d *Demo) AddNote(_ context.Context, items []Alert, text string) []CloseResult {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range items {
		d.notes[a.UID] = append(d.notes[a.UID], M{"author": "SOC", "time": time.Now().UTC().Format(time.RFC3339), "text": text})
	}
	return allOK(items)
}

var dAssignees = []Option{{ID: "1001", Text: "Alice Carter"}, {ID: "1002", Text: "Michael Brown"}, {ID: "1003", Text: "Emma Davis"}}

func (d *Demo) Assignees(context.Context) ([]Option, error) { return dAssignees, nil }

func (d *Demo) Assign(_ context.Context, items []Alert, userID string) []CloseResult {
	name := ""
	for _, o := range dAssignees {
		if o.ID == userID {
			name = o.Text
		}
	}
	if userID != "" && name == "" {
		return allFail(items, fmt.Errorf("unknown user"))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	want := map[string]bool{}
	for _, a := range items {
		want[a.UID] = true
	}
	for i := range d.alerts {
		if a := &d.alerts[i]; want[a.UID] {
			if name == "" {
				delete(a.Extra, "assigned_to")
			} else {
				a.Extra["assigned_to"] = name
			}
		}
	}
	return allOK(items)
}

func (d *Demo) push(age time.Duration) {
	d.seq++
	id := strconv.Itoa(d.seq)
	h, u := pickOne(dHosts), pickOne(dUsers)
	last := time.Now().Add(-age)
	firstT := last.Add(-time.Duration(rand.IntN(240)) * time.Minute)
	var a Alert
	t := pickOne(dS1)
	conf := "suspicious"
	if rand.Float64() < .6 {
		conf = "malicious"
	}
	mit := "not_mitigated"
	if rand.Float64() < .5 {
		mit = "mitigated"
	}
	a = mkAlert(d.key, id, t[0], SevS1(conf, mit))
	a.Host, a.IP, a.User = strings.ToUpper(h.name), h.ip, `CORP\`+u
	a.Category = t[1]
	a.Score = conf + " / " + mit
	a.Status = "unresolved"
	if rand.Float64() < .3 {
		a.Status = "in_progress"
	}
	a.Mitigation = mit
	if rand.Float64() < .75 { // listed in unified alerts too: can be assigned; the rest are legacy-only threats
		a.Extra["uam_id"] = "demo-uam-" + id
	}
	a.Site = "Head office"
	if rand.Float64() < .3 {
		a.Site = "Branch office"
	}
	on := !strings.EqualFold(h.name, "dc01") // one host stays offline so the demo shows both states
	a.AgentOnline = &on
	a.Extra["file_path"] = `C:\Users\` + u + `\AppData\Local\Temp\` + strings.Fields(t[0])[0]
	a.Extra["analyst_verdict"] = "undefined" // what SentinelOne sends before an analyst sets a verdict
	a.Raw = M{"id": id, "threatInfo": M{"threatName": t[0], "classification": t[1], "confidenceLevel": conf, "mitigationStatus": mit,
		"sha1": fmt.Sprintf("%040x", rand.Uint64()), "processUser": `CORP\` + u},
		"agentRealtimeInfo": M{"agentComputerName": strings.ToUpper(h.name), "agentOsName": "Windows 11 Enterprise", "agentIsActive": on},
		"indicators": []any{M{"category": "Persistence", "description": "Registry Run key created"},
			M{"category": "Evasion", "description": "Process hollowing detected"}}, "demo": true}
	a.FirstSeen, a.LastSeen = firstT.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339)
	// .invalid never resolves (RFC 6761): the button is visible in demo mode but goes nowhere
	ui := "https://" + d.key + ".demo.invalid"
	a.Link = ui + "/incidents/threats/" + a.ID + "/overview"
	d.alerts = append(d.alerts, a)
}

func (d *Demo) Detail(_ context.Context, a Alert) Detail {
	time.Sleep(350 * time.Millisecond)
	d.mu.Lock()
	defer d.mu.Unlock()
	var det Detail
	raw, _ := a.Raw.(M)
	det.add(a.SourceLabel+" record", "object", "detail", humanize(without(raw, "indicators")))
	notes := append([]any{M{"author": "analyst1", "time": a.FirstSeen, "text": "Initial triage: contacted the host owner."}}, d.notes[a.UID]...)
	det.Sections = append(det.Sections, Section{Title: "Notes", Kind: "notes", Tab: "notes", Data: notes})
	det.add("Indicators", "table", "analysis", arr(raw, "indicators"))
	det.add("Threat timeline", "table", "timeline", []any{
		M{"time": a.LastSeen, "type": "Threat detected", "description": "Threat " + a.Title + " detected", "detail": "Static AI"},
		M{"time": a.FirstSeen, "type": "Process created", "description": "explorer.exe → " + a.Title, "detail": ""},
	})
	det.Sections = append(det.Sections, Section{Title: "MITRE ATT&CK", Kind: "table", Tab: "analysis", Cols: []string{"tactic", "technique", "link"}, Data: []any{
		M{"tactic": "Execution", "technique": "T1204.002 Malicious File", "link": "https://attack.mitre.org/techniques/T1204/002/"},
		M{"tactic": "Defense Evasion", "technique": "T1027 Obfuscated Files or Information", "link": "https://attack.mitre.org/techniques/T1027/"},
	}})
	return det
}

func (d *Demo) Events(_ context.Context, a Alert) Detail {
	var det Detail
	time.Sleep(600 * time.Millisecond)
	det.add("Storyline events", "text", "events", "Data Lake: storyline events (demo).")
	var ev []any
	for i, x := range []string{"Process Creation", "File Creation", "IP Connect", "Registry Value Modified", "Process Termination"} {
		ev = append(ev, M{"time": time.Now().Add(-time.Duration(i*3) * time.Minute).Format(time.RFC3339), "event": x,
			"process": "EXCEL.EXE", "target": a.Title, "user": first(a.User, "CORP\\demo")})
	}
	det.Sections = append(det.Sections, Section{Title: "Storyline events (Data Lake)", Kind: "table", Tab: "events", Data: ev,
		Cols: []string{"time", "event", "process", "target", "user"}})
	return det
}

func (d *Demo) CloseOptions(context.Context) CloseMeta {
	return (&SentinelOne{base: &base{key: d.key, cfg: Config{}}}).CloseOptions(context.Background())
}

func (d *Demo) Close(_ context.Context, items []Alert, req CloseReq) []CloseResult {
	time.Sleep(500 * time.Millisecond)
	d.mu.Lock()
	defer d.mu.Unlock()
	meta := d.CloseOptions(context.Background())
	if meta.NeedsVerdict && req.Verdict == "" {
		return allFail(items, fmt.Errorf("no analyst verdict selected"))
	}
	rm := map[string]bool{}
	for _, a := range items {
		rm[a.UID] = true
	}
	kept := d.alerts[:0]
	for _, a := range d.alerts {
		if !rm[a.UID] {
			kept = append(kept, a)
		}
	}
	d.alerts = kept
	return allOK(items)
}
