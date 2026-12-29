package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"pyramid/sources"
)

// NotifyConfig sends new records and SLA breaches to chat webhooks, so nobody needs the console open.
type NotifyConfig struct {
	// ConsoleURL is linked from messages, e.g. http://soc-pc:8765/ (optional).
	ConsoleURL string          `json:"console_url"`
	Webhooks   []WebhookConfig `json:"webhooks"`
}

type WebhookConfig struct {
	Name string `json:"name"`
	// Format: teams (Workflows / Adaptive Card), slack, or generic (plain JSON).
	Format string `json:"format"`
	// The webhook URL is a secret: prefer url_store (set with -set-token NAME) or url_env.
	URL      string `json:"url"`
	URLEnv   string `json:"url_env"`
	URLStore string `json:"url_store"`
	// MinSeverity for new records (default high). SLA breaches are sent for every severity with an SLA.
	MinSeverity string   `json:"min_severity"`
	Sources     []string `json:"sources"` // empty = all
	NewAlerts   *bool    `json:"new_alerts"`
	SLABreaches *bool    `json:"sla_breaches"`
}

// Event is something worth telling the team about.
type Event struct {
	Kind   string // new | sla | test
	Alerts []sources.Alert
}

type HookStatus struct {
	Name      string `json:"name"`
	Format    string `json:"format"`
	Filter    string `json:"filter"`
	Sent      int    `json:"sent"`
	LastOK    string `json:"last_ok,omitempty"`
	LastError string `json:"last_error,omitempty"`
	ErrorAt   string `json:"error_at,omitempty"`
}

type hook struct {
	cfg    WebhookConfig
	url    func() (string, error)
	minSev int
	srcs   map[string]bool
	mu     sync.Mutex
	st     HookStatus
}

type Notifier struct {
	hooks      []*hook
	consoleURL string
	hc         *http.Client
	wg         sync.WaitGroup
}

func newNotifier(c NotifyConfig) (*Notifier, error) {
	n := &Notifier{consoleURL: strings.TrimSpace(c.ConsoleURL), hc: &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	for i, w := range c.Webhooks {
		if w.Name == "" {
			w.Name = fmt.Sprintf("webhook %d", i+1)
		}
		w.Format = strings.ToLower(first(w.Format, "generic"))
		if w.Format != "teams" && w.Format != "slack" && w.Format != "generic" {
			return nil, fmt.Errorf("notify %q: format must be teams, slack or generic", w.Name)
		}
		if w.MinSeverity != "" && !validSev(w.MinSeverity) {
			return nil, fmt.Errorf("notify %q: unknown min_severity %q", w.Name, w.MinSeverity)
		}
		if w.URL == "" && w.URLEnv == "" && w.URLStore == "" {
			return nil, fmt.Errorf("notify %q: set url_store, url_env or url", w.Name)
		}
		h := &hook{cfg: w, minSev: sevRank(w.MinSeverity, 3), srcs: map[string]bool{},
			url: tokenFunc(sources.Config{Token: w.URL, TokenEnv: w.URLEnv, TokenStore: w.URLStore})}
		for _, s := range w.Sources {
			h.srcs[strings.ToLower(s)] = true
		}
		filter := []string{}
		if w.NewAlerts == nil || *w.NewAlerts {
			filter = append(filter, "new records ≥ "+sources.SevName(h.minSev))
		}
		if w.SLABreaches == nil || *w.SLABreaches {
			filter = append(filter, "SLA breaches")
		}
		if len(w.Sources) > 0 {
			filter = append(filter, "sources: "+strings.Join(w.Sources, ", "))
		}
		h.st = HookStatus{Name: w.Name, Format: w.Format, Filter: strings.Join(filter, " · ")}
		n.hooks = append(n.hooks, h)
	}
	return n, nil
}

func (n *Notifier) status() []HookStatus {
	out := []HookStatus{}
	for _, h := range n.hooks {
		h.mu.Lock()
		out = append(out, h.st)
		h.mu.Unlock()
	}
	return out
}

// pick returns the records of ev this hook wants.
func (h *hook) pick(ev Event) []sources.Alert {
	switch ev.Kind {
	case "test":
		return ev.Alerts
	case "new":
		if h.cfg.NewAlerts != nil && !*h.cfg.NewAlerts {
			return nil
		}
	case "sla":
		if h.cfg.SLABreaches != nil && !*h.cfg.SLABreaches {
			return nil
		}
	}
	var out []sources.Alert
	for _, a := range ev.Alerts {
		if len(h.srcs) > 0 && !h.srcs[a.Source] {
			continue
		}
		if ev.Kind == "new" && a.SevRank < h.minSev {
			continue
		}
		out = append(out, a)
	}
	return out
}

// send delivers ev to every matching webhook in the background.
func (n *Notifier) send(ev Event) {
	for _, h := range n.hooks {
		list := h.pick(ev)
		if len(list) == 0 && ev.Kind != "test" {
			continue
		}
		n.wg.Add(1)
		go func(h *hook, list []sources.Alert) {
			defer n.wg.Done()
			n.deliver(h, ev.Kind, list)
		}(h, list)
	}
}

// coversAsNew reports whether every webhook that would announce a's SLA breach also announces a
// as a new record, so a record that arrives already overdue gets one message instead of two.
func (n *Notifier) coversAsNew(a sources.Alert) bool {
	for _, h := range n.hooks {
		if len(h.pick(Event{Kind: "sla", Alerts: []sources.Alert{a}})) == 0 {
			continue
		}
		if len(h.pick(Event{Kind: "new", Alerts: []sources.Alert{a}})) == 0 {
			return false
		}
	}
	return true
}

// sendTo delivers a test message to one webhook and waits for the result.
func (n *Notifier) sendTo(name string) error {
	for _, h := range n.hooks {
		if h.cfg.Name == name {
			return n.deliver(h, "test", nil)
		}
	}
	return fmt.Errorf("no webhook named %q", name)
}

func (n *Notifier) deliver(h *hook, kind string, list []sources.Alert) error {
	err := n.post(h, kind, list)
	h.mu.Lock()
	now := time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		h.st.LastError, h.st.ErrorAt = err.Error(), now
	} else {
		h.st.Sent++
		h.st.LastOK, h.st.LastError, h.st.ErrorAt = now, "", ""
	}
	h.mu.Unlock()
	if err != nil {
		fmt.Fprintf(os.Stderr, "notify %s: %v\n", h.cfg.Name, err)
	}
	return err
}

func (n *Notifier) post(h *hook, kind string, list []sources.Alert) error {
	raw, err := h.url()
	if err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid webhook url")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return fmt.Errorf("webhook url must be https")
	}
	body, err := json.Marshal(n.payload(h.cfg.Format, kind, list))
	if err != nil {
		return err
	}
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*2) * time.Second)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "pyramid/2")
		resp, err := n.hc.Do(req)
		if err != nil {
			cancel()
			last = fmt.Errorf("connection error: %v", unwrapURLErr(err)) // never print the URL: it is the secret
			continue
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		resp.Body.Close()
		cancel()
		if resp.StatusCode < 300 {
			return nil
		}
		last = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		if resp.StatusCode != 429 && resp.StatusCode < 500 {
			break
		}
	}
	return last
}

func unwrapURLErr(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

const maxListed = 10

func (n *Notifier) headline(kind string, list []sources.Alert) string {
	switch kind {
	case "test":
		return "Pyramid: test message"
	case "sla":
		if len(list) == 1 {
			a := list[0]
			return fmt.Sprintf("SLA breached: %s %s not %s in time", capital(a.Severity), a.SourceLabel, stageWord(a))
		}
		return fmt.Sprintf("SLA breached on %d records", len(list))
	}
	if len(list) == 1 {
		return fmt.Sprintf("New %s %s record", capital(list[0].Severity), list[0].SourceLabel)
	}
	c := map[string]int{}
	for _, a := range list {
		c[a.Severity]++
	}
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if c[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[s], s))
		}
	}
	return fmt.Sprintf("%d new records (%s)", len(list), strings.Join(parts, ", "))
}

func stageWord(a sources.Alert) string {
	if a.SLA != nil && a.SLA.Stage == "close" {
		return "closed"
	}
	return "taken"
}

// human formats a duration as "45 min", "1 h 17 min" or "2 d 3 h".
func human(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	switch {
	case m < 60:
		return fmt.Sprintf("%d min", max(m, 1))
	case m < 1440:
		if m%60 == 0 {
			return fmt.Sprintf("%d h", m/60)
		}
		return fmt.Sprintf("%d h %d min", m/60, m%60)
	}
	if h := (m % 1440) / 60; h > 0 {
		return fmt.Sprintf("%d d %d h", m/1440, h)
	}
	return fmt.Sprintf("%d d", m/1440)
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func first(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// detail is the one-line context of a record: host, IP, user, and SLA due time for breaches.
func detail(kind string, a sources.Alert) string {
	var p []string
	for _, v := range []string{a.Host, a.IP, a.User} {
		if v != "" {
			p = append(p, v)
		}
	}
	if kind == "new" && a.SLA != nil && breached(a, time.Now()) {
		p = append(p, fmt.Sprintf("already past its %s deadline (SLA %s)", a.SLA.Stage, human(time.Duration(a.SLA.Window)*time.Minute)))
	}
	if kind == "sla" && a.SLA != nil {
		if due, err := time.Parse(time.RFC3339, a.SLA.Due); err == nil {
			p = append(p, fmt.Sprintf("%s deadline passed %s ago (SLA %s)", a.SLA.Stage, human(time.Since(due)), human(time.Duration(a.SLA.Window)*time.Minute)))
		}
		if a.Owner != nil {
			p = append(p, "owner "+a.Owner.Who)
		}
	}
	return strings.Join(p, " · ")
}

func (n *Notifier) payload(format, kind string, list []sources.Alert) any {
	title := n.headline(kind, list)
	shown := list
	if len(shown) > maxListed {
		shown = shown[:maxListed]
	}
	more := len(list) - len(shown)
	switch format {
	case "slack":
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
		var b strings.Builder
		b.WriteString("*" + esc(title) + "*")
		if kind == "test" {
			b.WriteString("\nNotifications from Pyramid reach this channel.")
		}
		for _, a := range shown {
			t := esc(a.Title)
			if l := safeLink(a.Link); l != "" {
				t = "<" + l + "|" + t + ">"
			}
			fmt.Fprintf(&b, "\n• *%s* · %s · %s", capital(a.Severity), esc(a.SourceLabel), t)
			if d := detail(kind, a); d != "" {
				b.WriteString(" · " + esc(d))
			}
		}
		if more > 0 {
			fmt.Fprintf(&b, "\n…and %d more", more)
		}
		if n.consoleURL != "" {
			b.WriteString("\n<" + n.consoleURL + "|Open Pyramid>")
		}
		return map[string]any{"text": b.String()}
	case "teams":
		// Adaptive Card markdown has no reliable escape: keep brackets out of link text instead
		mdEsc := strings.NewReplacer("[", "(", "]", ")").Replace
		body := []any{map[string]any{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": true}}
		if kind == "test" {
			body = append(body, map[string]any{"type": "TextBlock", "text": "Notifications from Pyramid reach this channel.", "wrap": true})
		}
		for _, a := range shown {
			t := mdEsc(a.Title)
			if l := safeLink(a.Link); l != "" {
				t = "[" + t + "](" + l + ")"
			}
			line := fmt.Sprintf("**%s** · %s · %s", capital(a.Severity), a.SourceLabel, t)
			if d := detail(kind, a); d != "" {
				line += " · " + d
			}
			body = append(body, map[string]any{"type": "TextBlock", "text": line, "wrap": true, "spacing": "Small"})
		}
		if more > 0 {
			body = append(body, map[string]any{"type": "TextBlock", "text": fmt.Sprintf("…and %d more", more), "isSubtle": true})
		}
		card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
		if n.consoleURL != "" {
			card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open Pyramid", "url": n.consoleURL}}
		}
		return map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}}
	}
	recs := make([]any, 0, len(list))
	for _, a := range list {
		recs = append(recs, map[string]any{"uid": a.UID, "source": a.Source, "id": a.ID, "title": a.Title, "severity": a.Severity,
			"host": a.Host, "ip": a.IP, "user": a.User, "first_seen": a.FirstSeen, "last_seen": a.LastSeen, "link": a.Link,
			"owner": a.Owner, "sla": a.SLA})
	}
	return map[string]any{"event": kind, "title": title, "console_url": n.consoleURL, "records": recs}
}

func safeLink(l string) string {
	u, err := url.Parse(l)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.String()
}

// ---- new-record detection ----

// newArrivals returns records that were not in this source's previous successful poll. The first
// successful poll only primes the list. Records whose last activity is over a day old are not
// "new" (they come back into view when the list was cut at the limit).
func (s *slot) newArrivals(list []sources.Alert) []sources.Alert {
	seen := make(map[string]bool, len(list))
	var out []sources.Alert
	day := time.Now().Add(-24 * time.Hour)
	for _, a := range list {
		seen[a.UID] = true
		if !s.ready || s.seen[a.UID] {
			continue
		}
		if t, err := time.Parse(time.RFC3339, a.LastSeen); err == nil && t.Before(day) {
			continue
		}
		out = append(out, a)
	}
	s.seen, s.ready = seen, true
	return out
}
