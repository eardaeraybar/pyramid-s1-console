// Package sources contains the SentinelOne client and the shared alert model.
package sources

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Source is implemented by every product. Adding a product = adding one file.
type Source interface {
	Key() string
	Label() string
	ActionsEnabled() bool
	// Endpoint is the base URL shown on the Sources page (never contains credentials).
	Endpoint() string
	// List returns open offenses/detections/threats (called periodically).
	List(ctx context.Context) (ListResult, error)
	// Detail returns live, as-complete-as-possible details of one record.
	Detail(ctx context.Context, a Alert) Detail
	// Events runs slow event queries (e.g. Data Lake storyline); empty if not supported.
	Events(ctx context.Context, a Alert) Detail
	// CloseOptions returns the options for the close form (closing reason, verdict...).
	CloseOptions(ctx context.Context) CloseMeta
	// Close closes records in the source system.
	Close(ctx context.Context, items []Alert, req CloseReq) []CloseResult
	// Claim marks records as being worked on by an analyst in the source system, as far as
	// the product supports it. A result may be OK with a Warning when only part of it worked.
	Claim(ctx context.Context, items []Alert, req ClaimReq) []CloseResult
}

// ListResult is one poll of a source.
type ListResult struct {
	Alerts []Alert
	// Truncated explains each part of the list that hit its limit: open records may be missing.
	Truncated []string
	// IncompleteSites, when not nil, says that every truncation is limited to these sites
	// (Alert.Site values): records of other sites are complete, so their closes can be seen.
	IncompleteSites []string
	// Sites: every site the source was asked about, also those with no open record (shown in
	// the Site filter with a count of 0).
	Sites []string
}

// SLA is the deadline a record is currently measured against.
type SLA struct {
	Stage  string `json:"stage"`  // take (no owner yet) | close
	Due    string `json:"due"`    // RFC 3339
	Window int    `json:"window"` // minutes from first seen
}

// SevName returns the severity name of a rank (0 info .. 4 critical).
func SevName(r int) string { return sevNames[max(0, min(4, r))] }

// Owner is the analyst working on a record.
type Owner struct {
	Who string `json:"who"`
	At  string `json:"at,omitempty"`
	// External: taken from the source system (e.g. the SentinelOne assignee), not claimed in this console.
	External bool `json:"external,omitempty"`
}

type M = map[string]any

type Alert struct {
	UID         string `json:"uid"`
	Source      string `json:"source"`
	SourceLabel string `json:"source_label"`
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	SevRank     int    `json:"sev_rank"`
	Category    string `json:"category,omitempty"`
	Score       string `json:"score,omitempty"`
	Status      string `json:"status,omitempty"`
	// Mitigation is the endpoint mitigation state (SentinelOne threats: Mitigated, Not mitigated...).
	Mitigation string `json:"mitigation,omitempty"`
	// Site is the management site/tenant the record belongs to (SentinelOne).
	Site string `json:"site,omitempty"`
	Host string `json:"host,omitempty"`
	// AgentOnline: the endpoint agent is in contact with the console (SentinelOne threats); nil = unknown.
	AgentOnline *bool  `json:"agent_online,omitempty"`
	IP          string `json:"ip,omitempty"`
	SrcIP       string `json:"src_ip,omitempty"` // network source IP(s), comma separated
	DstIP       string `json:"dst_ip,omitempty"` // network destination IP(s), comma separated
	User        string `json:"user,omitempty"`
	FirstSeen   string `json:"first_seen,omitempty"`
	LastSeen    string `json:"last_seen,omitempty"`
	Count       *int64 `json:"count,omitempty"`
	Link        string `json:"link,omitempty"`
	Extra       M      `json:"extra,omitempty"`
	// Test: the record is from a test site (config test_sites): no SLA, notifications or reports.
	Test  bool   `json:"test,omitempty"`
	Owner *Owner `json:"owner,omitempty"`
	SLA   *SLA   `json:"sla,omitempty"`
	Raw   any    `json:"-"` // not sent in the list, served with details
}

// Section is one block in the detail panel.
// Kind: object (all fields flattened) | table (rows) | notes | text
// Tab:  detail (All fields) | notes | events (Storyline / Events) | timeline | analysis
type Section struct {
	Title string `json:"title"`
	Kind  string `json:"kind"`
	Tab   string `json:"tab"`
	Data  any    `json:"data"`
	// Cols is the column order of a table (else: time first, then by name).
	Cols []string `json:"cols,omitempty"`
}

type Detail struct {
	Sections []Section `json:"sections"`
	Errors   []string  `json:"errors"`
}

func (d *Detail) add(title, kind, tab string, data any) {
	if data == nil {
		return
	}
	if a, ok := data.([]any); ok && len(a) == 0 {
		return
	}
	d.Sections = append(d.Sections, Section{Title: title, Kind: kind, Tab: tab, Data: data})
}

func (d *Detail) err(what string, e error) {
	if e != nil {
		d.Errors = append(d.Errors, fmt.Sprintf("%s: %v", what, e))
	}
}

type CloseReq struct {
	UIDs    []string `json:"uids"`
	Analyst string   `json:"analyst"`
	Verdict string   `json:"verdict"`
	Note    string   `json:"note"`
	// Confirm is the record count typed by the analyst for a guarded close.
	Confirm string `json:"confirm,omitempty"`
}

type CloseResult struct {
	UID     string `json:"uid"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Warning string `json:"warning,omitempty"`
}

type ClaimReq struct {
	UIDs    []string `json:"uids"`
	Analyst string   `json:"analyst"`
	Note    string   `json:"note"`
	Release bool     `json:"release"`
}

// claimNote is the text written to the source system when a record is claimed.
func claimNote(req ClaimReq) string {
	n := "[Pyramid] In progress: " + req.Analyst
	if req.Note != "" {
		n += "\n" + req.Note
	}
	return n
}

type Option struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

type CloseMeta struct {
	Enabled      bool     `json:"enabled"`
	Action       string   `json:"action"`
	Hint         string   `json:"hint,omitempty"`
	NeedsVerdict bool     `json:"needs_verdict"`
	Verdicts     []Option `json:"verdicts,omitempty"`
	Error        string   `json:"error,omitempty"`
	// ClaimAction describes what "Take" does in this product.
	ClaimAction string `json:"claim_action,omitempty"`
	// CanAssign: records can be assigned to the product's own users (see Assigner).
	CanAssign bool `json:"can_assign,omitempty"`
	// CanNote: a note can be added to records from the console (see Noter).
	CanNote bool `json:"can_note,omitempty"`
	// Statuses: the statuses a record can be set to from the console (see StatusSetter).
	Statuses []Option `json:"statuses,omitempty"`
	// Mitigations: endpoint actions for threats (see Mitigator); one record at a time.
	Mitigations []Option `json:"mitigations,omitempty"`
	// FetchFile: a threat's file can be uploaded by the agent and downloaded (see FileFetcher).
	FetchFile bool `json:"fetch_file,omitempty"`
}

// Assigner is implemented by sources whose records can be assigned to one of the product's users.
type Assigner interface {
	// Assignees lists the users a record can be assigned to.
	Assignees(ctx context.Context) ([]Option, error)
	// Assign sets the assignee of records in the source; userID "" removes the assignee.
	Assign(ctx context.Context, items []Alert, userID string) []CloseResult
}

func allFail(items []Alert, err error) []CloseResult {
	out := make([]CloseResult, 0, len(items))
	for _, a := range items {
		out = append(out, CloseResult{UID: a.UID, Error: err.Error()})
	}
	return out
}

// AllFail fails every record with the same message.
func AllFail(items []Alert, msg string) []CloseResult { return allFail(items, errors.New(msg)) }

func allWarn(items []Alert, w string) []CloseResult {
	out := make([]CloseResult, 0, len(items))
	for _, a := range items {
		out = append(out, CloseResult{UID: a.UID, OK: true, Warning: w})
	}
	return out
}

func allOK(items []Alert) []CloseResult {
	out := make([]CloseResult, 0, len(items))
	for _, a := range items {
		out = append(out, CloseResult{UID: a.UID, OK: true})
	}
	return out
}

// ---- configuration ----

type Config struct {
	Enabled *bool  `json:"enabled"`
	URL     string `json:"url"`
	UIURL   string `json:"ui_url"`
	// LinkTemplate overrides the "Open in …" link: {ui} = ui_url (or url), {id} = record id.
	// StarLinkTemplate does the same for SentinelOne STAR / custom-rule alerts.
	LinkTemplate     string `json:"link_template"`
	StarLinkTemplate string `json:"star_link_template"`
	ActionsEnabled   *bool  `json:"actions_enabled"`

	Token      string `json:"token"`
	TokenEnv   string `json:"token_env"`
	TokenStore string `json:"token_store"`

	VerifyTLS *bool  `json:"verify_tls"`
	CAFile    string `json:"ca_file"`

	Limit       int    `json:"limit"`
	EventsLimit int    `json:"events_limit"`
	Timeout     int    `json:"timeout"`
	APIVersion  string `json:"api_version"`

	// SentinelOne
	IncidentStatuses *string `json:"incident_statuses"`
	SiteIDs          string  `json:"site_ids"`
	AccountIDs       string  `json:"account_ids"`
	IncludeStar      bool    `json:"include_star_alerts"`
	// UnifiedAlerts also lists the console's unified alerts (Anomaly Detection, CWS, new STAR...). Default on.
	UnifiedAlerts *bool `json:"unified_alerts"`
	// AutoClose (SentinelOne): the open records of these sites are given a verdict, noted and
	// resolved on every poll, by filter (site + open + created before a cut-off), oldest first.
	// Meant for test traffic such as a breach-and-attack simulation.
	AutoClose *AutoCloseConfig `json:"auto_close"`
}

type AutoCloseConfig struct {
	Sites []string `json:"sites"`
	// AssignTo: no longer used (closing by filter cannot assign); kept so old configs still load.
	AssignTo string `json:"assign_to"`
	// Verdict: true_positive_benign (default) or true_positive.
	Verdict string `json:"verdict"`
	// Batch: at most this many threats and this many unified alerts per poll; default and
	// maximum 4500 (SentinelOne refuses a threat action on more than 5000).
	Batch int `json:"batch"`
}

func (c Config) On() bool      { return c.Enabled == nil || *c.Enabled }
func (c Config) Actions() bool { return c.ActionsEnabled == nil || *c.ActionsEnabled }
func (c Config) Verify() bool  { return c.VerifyTLS == nil || *c.VerifyTLS }
func (c Config) limit() int {
	if c.Limit <= 0 {
		return 500
	}
	return c.Limit
}
func (c Config) eventsLimit() int {
	if c.EventsLimit <= 0 {
		return 200
	}
	return c.EventsLimit
}

var labels = map[string]string{"sentinelone": "SentinelOne"}

var Keys = []string{"sentinelone"}

func LabelOf(k string) string { return labels[k] }

// New creates a source from config. token resolves the API token lazily (on first use).
func New(key string, cfg Config, token func() (string, error)) (Source, error) {
	b := &base{key: key, cfg: cfg}
	switch key {
	case "sentinelone":
		c, err := newClient(cfg, func() (map[string]string, error) {
			t, err := token()
			if err != nil {
				return nil, err
			}
			return map[string]string{"Authorization": "ApiToken " + t}, nil
		})
		if err != nil {
			return nil, fmt.Errorf("sentinelone: %w", err)
		}
		b.c = c
		return &SentinelOne{base: b}, nil
	}
	return nil, fmt.Errorf("unknown source: %s", key)
}

type base struct {
	key string
	cfg Config
	c   *client
}

func (b *base) Key() string          { return b.key }
func (b *base) Label() string        { return labels[b.key] }
func (b *base) ActionsEnabled() bool { return b.cfg.Actions() }
func (b *base) Endpoint() string     { return b.c.base }
func (b *base) Events(context.Context, Alert) Detail {
	return Detail{}
}

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func mkAlert(key, id, title string, sev int) Alert {
	if sev < 0 {
		sev = 0
	}
	if sev > 4 {
		sev = 4
	}
	if title == "" {
		title = "(untitled)"
	}
	return Alert{
		UID: key + ":" + id, Source: key, SourceLabel: labels[key], ID: id,
		Title: title, Severity: sevNames[sev], SevRank: sev, Extra: M{},
	}
}

// ---- severity normalisation (0=info .. 4=critical) ----

func SevS1(confidence, mitigation string) int {
	mitigated := mitigation == "mitigated" || mitigation == "marked_as_benign"
	switch {
	case confidence == "malicious" && !mitigated:
		return 4
	case confidence == "malicious":
		return 3
	case confidence == "suspicious":
		return 2
	}
	return 1
}

// Perm is one thing the console may do in a source, as the source reports it for this token.
type Perm struct {
	ID   string `json:"id"` // close | verdict | assign | note | claim
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Why  string `json:"why,omitempty"`
}

// Perms is what a source's token is allowed to do, checked against the source itself.
type Perms struct {
	Role    string `json:"role,omitempty"`
	Items   []Perm `json:"items,omitempty"`
	Checked string `json:"checked"`
	Error   string `json:"error,omitempty"`
}

// ClosedAlert is a record that was closed in the source at At.
type ClosedAlert struct {
	Alert
	At time.Time
}

// ClosedLister is implemented by sources that can list what was closed in them since a time, to
// fill the history for a period the console was not running. Sites for which skip is true are
// left out. The notes say what could not be read completely.
type ClosedLister interface {
	ClosedSince(ctx context.Context, from time.Time, skip func(site string) bool) (list []ClosedAlert, notes []string, err error)
}

// PermChecker is implemented by sources that can report the token's permissions.
type PermChecker interface {
	Perms(ctx context.Context) Perms
}

// Noter is implemented by sources whose records can get a note from the console.
type Noter interface {
	AddNote(ctx context.Context, items []Alert, text string) []CloseResult
}
