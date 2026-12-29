package sources

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type SentinelOne struct {
	*base
	starMode atomic.Int32 // remembered STAR query mode (see starFilterSort)
	// sampleUAM is an open unified alert id, used to ask which actions the token's role has.
	sampleUAM atomic.Value

	// site id -> name, for STAR alerts (they carry only siteId). Refreshed at most hourly.
	siteMu  sync.Mutex
	sites   map[string]string
	sitesAt time.Time
	// agent uuid -> site name, for unified alerts (cleared hourly)
	agentSite   map[string]string
	agentSiteAt time.Time
	users       []Option // assignable console users (cached ten minutes)
	usersAt     time.Time
	// acPending: the unified alerts detected before acPending.to were sent to SentinelOne by the
	// last auto_close pass and are not closed yet; acPending.at is when (see AutoClose)
	acPending struct{ to, at time.Time }
	seen      map[string]string // user id -> name of assignees seen on alerts (see noteAssignees)
}

// siteNames returns the site id -> name map, loading it when it is missing or an hour old.
// A failed load is retried after five minutes; the old map (if any) is kept meanwhile.
func (s *SentinelOne) siteNames(ctx context.Context) map[string]string {
	s.siteMu.Lock()
	defer s.siteMu.Unlock()
	if s.sites != nil && time.Since(s.sitesAt) < time.Hour {
		return s.sites
	}
	m, err := s.c.getM(ctx, s1+"/sites", url.Values{"limit": {"1000"}})
	if err != nil {
		s.sitesAt = time.Now().Add(-55 * time.Minute)
		if s.sites == nil {
			s.sites = map[string]string{}
		}
		return s.sites
	}
	names := map[string]string{}
	for _, x := range arr(obj(m, "data"), "sites") {
		if st, ok := x.(M); ok && str(st, "id") != "" {
			names[str(st, "id")] = str(st, "name")
		}
	}
	s.sites, s.sitesAt = names, time.Now()
	return names
}

const s1 = "/web/api/v2.1"

func (s *SentinelOne) statuses() string {
	if s.cfg.IncidentStatuses != nil {
		return *s.cfg.IncidentStatuses
	}
	return "unresolved,in_progress"
}

func (s *SentinelOne) scope(ctx context.Context) url.Values {
	q := url.Values{}
	if v := s.siteIDs(ctx); v != "" {
		q.Set("siteIds", v)
	}
	if s.cfg.AccountIDs != "" {
		q.Set("accountIds", s.cfg.AccountIDs)
	}
	return q
}

// paged follows nextCursor up to the configured limit. total is pagination.totalItems (0 if not
// reported); more is true when records were left unread because of the limit.
func (s *SentinelOne) paged(ctx context.Context, path string, q url.Values) (items []any, total int64, more bool, err error) {
	return s.pagedN(ctx, path, q, s.cfg.limit())
}

func (s *SentinelOne) pagedN(ctx context.Context, path string, q url.Values, limit int) (items []any, total int64, more bool, err error) {
	cursor := ""
	for page := 0; page < 50; page++ {
		qq := url.Values{}
		for k, v := range q {
			qq[k] = v
		}
		if cursor != "" {
			qq.Set("cursor", cursor)
		}
		m, err := s.c.getM(ctx, path, qq)
		if err != nil {
			return nil, 0, false, err
		}
		data, ok := m["data"].([]any)
		if !ok {
			return nil, 0, false, fmt.Errorf("unexpected response (no 'data')")
		}
		items = append(items, data...)
		pg := obj(m, "pagination")
		if t, ok := num(pg, "totalItems"); ok && page == 0 {
			total = t
		}
		cursor = str(pg, "nextCursor")
		if cursor == "" {
			break
		}
		if len(items) >= limit {
			more = true
			break
		}
	}
	if cursor != "" {
		more = true
	}
	if len(items) > limit {
		items = items[:limit]
		more = true
	}
	return items, total, more, nil
}

func truncMsg(what string, got int, total int64, limit int) string {
	if total > int64(got) {
		return fmt.Sprintf("%s: showing %d of %d (limit %d)", what, got, total, limit)
	}
	return fmt.Sprintf("%s: limit of %d reached, older records are not shown", what, limit)
}

// STAR query modes, tried in order. The status filter is sent to the API so the limit is spent on
// open alerts only; if the console rejects a parameter (HTTP 400) the next, simpler mode is used.
const (
	starFilterSort = iota // incidentStatus filter + newest first
	starFilter            // incidentStatus filter only
	starPlain             // no server-side filter: statuses are filtered here
)

func (s *SentinelOne) starQuery(ctx context.Context, mode int) url.Values {
	q := s.scope(ctx)
	q.Set("limit", strconv.Itoa(min(s.cfg.limit(), 1000)))
	if mode <= starFilter {
		if st := s.statuses(); st != "" {
			q.Set("incidentStatus", strings.ToUpper(st))
		}
	}
	if mode == starFilterSort {
		q.Set("sortBy", "alertInfoCreatedAt")
		q.Set("sortOrder", "desc")
	}
	return q
}

func (s *SentinelOne) listStar(ctx context.Context) ([]Alert, []string, error) {
	var items []any
	var total int64
	var more bool
	var err error
	mode := int(s.starMode.Load())
	for ; mode <= starPlain; mode++ {
		items, total, more, err = s.paged(ctx, s1+"/cloud-detection/alerts", s.starQuery(ctx, mode))
		if err == nil || !isHTTP(err, 400) || mode == starPlain {
			break
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("STAR alerts: %w", err)
	}
	if int(s.starMode.Load()) != mode {
		s.starMode.Store(int32(mode))
	}
	want := map[string]bool{}
	for _, w := range strings.Split(s.statuses(), ",") {
		if w = strings.ToLower(strings.TrimSpace(w)); w != "" {
			want[w] = true
		}
	}
	var out []Alert
	var names map[string]string
	for _, x := range items {
		if m, ok := x.(M); ok {
			a := s.mapStar(m)
			if len(want) == 0 || want[strings.ToLower(a.Status)] {
				if a.Site == "" {
					if id := str(obj(m, "agentDetectionInfo"), "siteId"); id != "" {
						if names == nil {
							names = s.siteNames(ctx)
						}
						a.Site = first(names[id], "site "+id)
					}
				}
				out = append(out, a)
			}
		}
	}
	var trunc []string
	if more {
		if mode == starPlain && len(want) > 0 {
			trunc = append(trunc, fmt.Sprintf("STAR alerts: the API did not accept a status filter, so only the first %d STAR alerts of any status were checked; open ones may be missing", s.cfg.limit()))
		} else {
			trunc = append(trunc, truncMsg("STAR alerts", len(items), total, s.cfg.limit()))
		}
	}
	return out, trunc, nil
}

// siteCtx carries the one site a per-site List pass is limited to.
type siteCtx struct{}

// siteIDs: the site of the current per-site pass, or site_ids from the config.
func (s *SentinelOne) siteIDs(ctx context.Context) string {
	if v, ok := ctx.Value(siteCtx{}).(string); ok {
		return v
	}
	return s.cfg.SiteIDs
}

// List lists each configured site on its own, so that "limit" applies per site: a site with a
// huge backlog (a test site) cannot push the other sites' records out of the list,
// and its truncation does not stop closes being seen in the other sites.
func (s *SentinelOne) List(ctx context.Context) (ListResult, error) {
	var ids []string
	for _, x := range strings.Split(s.cfg.SiteIDs, ",") {
		if x = strings.TrimSpace(x); x != "" {
			ids = append(ids, x)
		}
	}
	if len(ids) < 2 {
		return s.listScope(ctx)
	}
	names := s.siteNames(ctx)
	res := ListResult{IncompleteSites: []string{}}
	for _, id := range ids {
		r, err := s.listScope(context.WithValue(ctx, siteCtx{}, id))
		name := first(names[id], "site "+id)
		res.Sites = append(res.Sites, name)
		if err != nil {
			return ListResult{}, fmt.Errorf("%s: %w", name, err)
		}
		for i := range r.Alerts {
			if r.Alerts[i].Site == "" {
				r.Alerts[i].Site = name
			}
		}
		res.Alerts = append(res.Alerts, r.Alerts...)
		if len(r.Truncated) > 0 {
			res.IncompleteSites = append(res.IncompleteSites, name)
			for _, t := range r.Truncated {
				res.Truncated = append(res.Truncated, name+": "+t)
			}
		}
	}
	return res, nil
}

// listScope lists one scope: a single site in a per-site pass, otherwise site_ids/account_ids.
func (s *SentinelOne) listScope(ctx context.Context) (ListResult, error) {
	q := s.scope(ctx)
	q.Set("limit", strconv.Itoa(min(s.cfg.limit(), 1000)))
	q.Set("sortBy", "createdAt")
	q.Set("sortOrder", "desc")
	if st := s.statuses(); st != "" {
		q.Set("incidentStatuses", st)
	}
	threats, total, more, err := s.paged(ctx, s1+"/threats", q)
	if err != nil {
		return ListResult{}, err
	}
	var res ListResult
	res.Alerts = make([]Alert, 0, len(threats))
	for _, x := range threats {
		if t, ok := x.(M); ok {
			res.Alerts = append(res.Alerts, s.mapThreat(t))
		}
	}
	if more {
		res.Truncated = append(res.Truncated, truncMsg("threats", len(threats), total, s.cfg.limit()))
	}
	if s.cfg.IncludeStar {
		stars, tr, err := s.listStar(ctx)
		if err != nil {
			return ListResult{}, err
		}
		res.Alerts = append(res.Alerts, stars...)
		res.Truncated = append(res.Truncated, tr...)
	}
	if s.unifiedOn() {
		known := make(map[string]*Alert, len(res.Alerts))
		for i := range res.Alerts {
			known[res.Alerts[i].ID] = &res.Alerts[i]
		}
		uam, tr, err := s.listUnified(ctx, known)
		if err != nil {
			// keep threats usable; marking the poll incomplete stops unified alerts that are only
			// missing from this poll from being counted as closed
			res.Truncated = append(res.Truncated, err.Error()+" (Anomaly Detection, CWS and STAR alerts are not shown; set unified_alerts to false to turn this off)")
		} else {
			res.Alerts = append(res.Alerts, uam...)
			res.Truncated = append(res.Truncated, tr...)
		}
	}
	return res, nil
}

func (s *SentinelOne) mapThreat(t M) Alert {
	ti, ar, ad := obj(t, "threatInfo"), obj(t, "agentRealtimeInfo"), obj(t, "agentDetectionInfo")
	g := func(k string) string { return first(str(ti, k), str(t, k)) }
	conf := strings.ToLower(g("confidenceLevel"))
	mit := strings.ToLower(g("mitigationStatus"))
	id := str(t, "id")
	a := mkAlert(s.key, id, g("threatName"), SevS1(conf, mit))
	a.Category = g("classification")
	a.Score = first(conf, "?") + " / " + first(mit, "?")
	a.Status = g("incidentStatus")
	a.Mitigation = mit
	a.Site = first(str(ad, "siteName"), str(ar, "siteName"))
	a.Host = first(str(ar, "agentComputerName"), str(ad, "agentComputerName"))
	if v, ok := ar["agentIsActive"].(bool); ok {
		a.AgentOnline = &v
	}
	if strings.EqualFold(str(ar, "agentNetworkStatus"), "disconnected") {
		a.Extra["network"] = "isolated (network quarantine)"
	}
	if ip := str(ad, "agentIpV4"); ip != "" {
		a.IP = strings.TrimSpace(strings.Split(ip, ",")[0])
	}
	a.User = first(g("processUser"), str(ad, "agentLastLoggedInUserName"))
	a.FirstSeen = toISO(first(str(ti, "createdAt"), str(t, "createdAt")))
	a.LastSeen = first(toISO(first(str(ti, "updatedAt"), str(t, "updatedAt"))), a.FirstSeen)
	a.Link = s.c.link(s.c.tpl, s.c.ui+"/incidents/threats/"+url.PathEscape(id)+"/overview", id)
	for k, v := range map[string]string{
		"os":              first(str(ar, "agentOsName"), str(ad, "agentOsName")),
		"analyst_verdict": g("analystVerdict"),
		"file_path":       g("filePath"),
		"sha1":            g("sha1"),
		"detection_type":  g("detectionType"),
		"engine":          joinAny(arr(ti, "engines")),
		"initiated_by":    g("initiatedBy"),
		"agent_version":   first(str(ar, "agentVersion"), str(ad, "agentVersion")),
	} {
		if v != "" {
			a.Extra[k] = v
		}
	}
	a.Raw = t
	return a
}

func joinAny(v []any) string {
	var s []string
	for _, x := range v {
		s = append(s, fmt.Sprint(x))
	}
	return strings.Join(s, ", ")
}

func (s *SentinelOne) mapStar(x M) Alert {
	ai, ri, adi, sp := obj(x, "alertInfo"), obj(x, "ruleInfo"), obj(x, "agentDetectionInfo"), obj(x, "sourceProcessInfo")
	sev := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
	sv, ok := sev[strings.ToLower(str(ri, "severity"))]
	if !ok {
		sv = 1
	}
	id := first(str(ai, "alertId"), str(x, "id"))
	a := mkAlert(s.key, "star-"+id, str(ri, "name"), sv)
	a.ID = id
	a.Category = "STAR / Custom Rule"
	a.Score = str(ri, "severity")
	a.Status = str(ai, "incidentStatus")
	a.Host = str(adi, "name")
	a.Site = str(adi, "siteName")
	a.User = str(sp, "user")
	a.SrcIP, a.DstIP = str(ai, "srcIp"), str(ai, "dstIp")
	a.FirstSeen = toISO(ai["createdAt"])
	a.LastSeen = first(toISO(ai["updatedAt"]), a.FirstSeen)
	// no stable per-alert console URL across versions: the alerts list unless star_link_template is set
	a.Link = s.c.link(s.c.star, s.c.ui+"/incidents/alerts", id)
	a.Extra["star"] = "true"
	for k, v := range map[string]string{
		"rule_description": str(ri, "description"),
		"analyst_verdict":  str(ai, "analystVerdict"),
		"process":          str(sp, "name"),
	} {
		if v != "" {
			a.Extra[k] = v
		}
	}
	a.Raw = x
	return a
}

func isStar(a Alert) bool { return strings.HasPrefix(a.UID, a.Source+":star-") }

func (s *SentinelOne) Detail(ctx context.Context, a Alert) Detail {
	if isUnified(a) {
		return s.detailUnified(ctx, a)
	}
	var d Detail
	if isStar(a) {
		m, err := s.c.getM(ctx, s1+"/cloud-detection/alerts", url.Values{"ids": {a.ID}})
		d.err("STAR alert", err)
		if list := arr(m, "data"); len(list) > 0 {
			d.add("STAR alert", "object", "detail", list[0])
		} else if raw, ok := a.Raw.(M); ok {
			d.add("STAR alert", "object", "detail", raw)
		}
		return d
	}
	var threat M
	var notes, timeline []any
	var eT, eN, eL error
	par(
		func() {
			m, err := s.c.getM(ctx, s1+"/threats", url.Values{"ids": {a.ID}})
			eT = err
			if list := arr(m, "data"); len(list) > 0 {
				threat, _ = list[0].(M)
			}
		},
		func() {
			m, err := s.c.getM(ctx, s1+"/threats/"+url.PathEscape(a.ID)+"/notes", url.Values{"limit": {"100"}})
			eN = err
			for _, x := range arr(m, "data") {
				n, _ := x.(M)
				notes = append(notes, M{"author": first(str(n, "creator"), str(n, "creatorId")), "time": toISO(n["createdAt"]), "text": str(n, "text")})
			}
		},
		func() {
			m, err := s.c.getM(ctx, s1+"/threats/"+url.PathEscape(a.ID)+"/timeline", url.Values{"limit": {"200"}, "sortOrder": {"desc"}})
			eL = err
			for _, x := range arr(m, "data") {
				e, _ := x.(M)
				timeline = append(timeline, M{
					"time": toISO(e["createdAt"]), "type": str(e, "activityType"),
					"description": first(str(e, "primaryDescription"), str(obj(e, "data"), "description")),
					"detail":      str(e, "secondaryDescription"),
				})
			}
		},
	)
	d.err("Threat", eT)
	d.err("Notes", eN)
	d.err("Timeline", eL)
	if threat == nil {
		threat, _ = a.Raw.(M)
	}
	if threat != nil {
		d.add("Threat", "object", "detail", without(threat, "indicators", "mitigationStatus"))
		d.add("Indicators", "table", "analysis", arr(threat, "indicators"))
		d.add("Mitigation history", "table", "timeline", arr(threat, "mitigationStatus"))
	}
	if notes == nil {
		notes = []any{}
	}
	d.Sections = append(d.Sections, Section{Title: "Notes", Kind: "notes", Tab: "notes", Data: notes})
	d.add("Threat timeline", "table", "timeline", timeline)

	if agentID := str(obj(threat, "agentRealtimeInfo"), "agentId"); agentID != "" {
		m, err := s.c.getM(ctx, s1+"/agents", url.Values{"ids": {agentID}})
		d.err("Agent", err)
		if list := arr(m, "data"); len(list) > 0 {
			ag, _ := list[0].(M)
			d.add("Agent: "+str(ag, "computerName"), "object", "detail", without(ag, "networkInterfaces"))
			d.add("Network interfaces", "table", "detail", arr(ag, "networkInterfaces"))
		}
	}
	return d
}

// s1Verdicts are the analyst verdicts of SentinelOne unified alerts (the console's current list).
// Legacy threats and STAR alerts know only four; legacyVerdict maps these onto them.
var s1Verdicts = []Option{
	{ID: "TRUE_POSITIVE_BENIGN", Text: "True positive – Benign"},
	{ID: "TRUE_POSITIVE_BENIGN_BUT_SUSPICIOUS", Text: "True positive – Benign but suspicious"},
	{ID: "TRUE_POSITIVE_MALWARE", Text: "True positive – Malware"},
	{ID: "TRUE_POSITIVE_RANSOMWARE", Text: "True positive – Ransomware"},
	{ID: "TRUE_POSITIVE_PUA_ADWARE", Text: "True positive – PUA / adware"},
	{ID: "TRUE_POSITIVE_EXPLOITATION_TOOLS", Text: "True positive – Exploitation tools"},
	{ID: "TRUE_POSITIVE_PHISHING_ATTACK", Text: "True positive – Phishing attack"},
	{ID: "TRUE_POSITIVE_UNAUTHORIZED_ACCESS", Text: "True positive – Unauthorized access"},
	{ID: "TRUE_POSITIVE_INSIDER_THREAT", Text: "True positive – Insider threat"},
	{ID: "TRUE_POSITIVE_DATA_EXFILTRATION", Text: "True positive – Data exfiltration"},
	{ID: "TRUE_POSITIVE_DENIAL_OF_SERVICE", Text: "True positive – Denial of service"},
	{ID: "TRUE_POSITIVE_ADVANCED_PERSISTENT_THREAT", Text: "True positive – Advanced persistent threat"},
	{ID: "TRUE_POSITIVE_POLICY_VIOLATION", Text: "True positive – Policy violation"},
	{ID: "TRUE_POSITIVE_UNDEFINED", Text: "True positive – Undefined"},
	{ID: "FALSE_POSITIVE_BENIGN", Text: "False positive – Benign"},
	{ID: "FALSE_POSITIVE_BENIGN_BUT_SUSPICIOUS", Text: "False positive – Benign but suspicious"},
	{ID: "FALSE_POSITIVE_SYSTEM_ERROR", Text: "False positive – System error"},
	{ID: "FALSE_POSITIVE_USER_ERROR", Text: "False positive – User error"},
	{ID: "FALSE_POSITIVE_UNDEFINED", Text: "False positive – Undefined"},
	{ID: "UNDEFINED", Text: "Undefined"},
}

// legacyVerdict maps a verdict (unified or legacy id) onto the four legacy threat verdicts.
func legacyVerdict(v string) string {
	switch u := strings.ToUpper(v); {
	case strings.HasSuffix(u, "BENIGN_BUT_SUSPICIOUS"), u == "SUSPICIOUS":
		return "suspicious"
	case strings.HasPrefix(u, "TRUE_POSITIVE"):
		return "true_positive"
	case strings.HasPrefix(u, "FALSE_POSITIVE"):
		return "false_positive"
	}
	return "undefined"
}

func (s *SentinelOne) CloseOptions(context.Context) CloseMeta {
	return CloseMeta{
		Enabled: s.ActionsEnabled(), Action: "Set analyst verdict, then resolve",
		NeedsVerdict: true, Verdicts: s1Verdicts, CanAssign: s.unifiedOn(), CanNote: true,
		Hint:        "Only the status and verdict change; no mitigation (kill/quarantine) is performed. Notes are not added to STAR alerts.",
		ClaimAction: "Set the status to In progress in SentinelOne and add a note with your name",
		Statuses:    s1Statuses,
		Mitigations: s1MitigationOptions,
		FetchFile:   true,
	}
}

func (s *SentinelOne) Close(ctx context.Context, items []Alert, req CloseReq) []CloseResult {
	if req.Verdict == "" {
		return allFail(items, fmt.Errorf("no analyst verdict selected"))
	}
	// A threat that is also a unified alert is closed through the unified alert: it keeps the
	// detailed verdict, SentinelOne resolves the threat with it, and the note is written once.
	var threats, stars, uam []Alert
	for _, a := range items {
		if isUnified(a) || (!isStar(a) && uamID(a) != "") {
			uam = append(uam, a)
		} else if isStar(a) {
			stars = append(stars, a)
		} else {
			threats = append(threats, a)
		}
	}
	var out []CloseResult
	if len(threats) > 0 {
		out = append(out, s.closeGroup(ctx, threats, s1+"/threats", legacyVerdict(req.Verdict), "resolved", req.Note, true)...)
	}
	if len(stars) > 0 {
		out = append(out, s.closeGroup(ctx, stars, s1+"/cloud-detection/alerts", strings.ToUpper(legacyVerdict(req.Verdict)), "RESOLVED", req.Note, false)...)
	}
	if len(uam) > 0 {
		out = append(out, s.closeUAM(ctx, uam, req.Verdict, req.Note)...)
	}
	return out
}

func (s *SentinelOne) closeGroup(ctx context.Context, items []Alert, p, verdict, status, note string, notes bool) []CloseResult {
	ids := make([]string, 0, len(items))
	for _, a := range items {
		ids = append(ids, a.ID)
	}
	filter := M{"ids": ids}
	if _, err := s.c.do(ctx, "POST", p+"/analyst-verdict", nil, M{"filter": filter, "data": M{"analystVerdict": verdict}}, nil); err != nil {
		return allFail(items, fmt.Errorf("verdict: %w", err))
	}
	if note != "" && notes {
		if _, err := s.c.do(ctx, "POST", p+"/notes", nil, M{"filter": filter, "data": M{"text": note}}, nil); err != nil {
			return allFail(items, fmt.Errorf("could not add note (verdict was already set): %w", err))
		}
	}
	res, err := s.c.do(ctx, "POST", p+"/incident", nil, M{"filter": filter, "data": M{"incidentStatus": status}}, nil)
	if err != nil {
		return allFail(items, fmt.Errorf("incident status (verdict was already set): %w", err))
	}
	if n := affected(res); n == 0 {
		return allFail(items, fmt.Errorf("source updated 0 records (permissions or scope?)"))
	}
	return allOK(items)
}

func (s *SentinelOne) Claim(ctx context.Context, items []Alert, req ClaimReq) []CloseResult {
	var threats, stars, uam []Alert
	for _, a := range items {
		if isUnified(a) {
			uam = append(uam, a)
		} else if isStar(a) {
			stars = append(stars, a)
		} else {
			threats = append(threats, a)
		}
	}
	var out []CloseResult
	if len(threats) > 0 {
		res := s.claimGroup(ctx, threats, s1+"/threats", "in_progress", claimNote(req))
		// a role that cannot change threats (Viewer) can still add a unified alert note
		var noted []Alert
		for _, a := range threats {
			if uamID(a) != "" {
				noted = append(noted, a)
			}
		}
		for i, r := range res {
			if r.Warning == "" || !strings.HasPrefix(r.Warning, "taken in the console only") {
				continue
			}
			for _, a := range noted {
				if a.UID == r.UID {
					if err := s.uamNote(ctx, []Alert{a}, claimNote(req)); err == nil {
						res[i].Warning = "status not changed in SentinelOne (" + strings.TrimPrefix(r.Warning, "taken in the console only; SentinelOne status was not changed: ") + "); a note with your name was added"
					}
				}
			}
		}
		out = append(out, res...)
	}
	if len(stars) > 0 {
		out = append(out, s.claimGroup(ctx, stars, s1+"/cloud-detection/alerts", "IN_PROGRESS", "")...)
	}
	if len(uam) > 0 {
		out = append(out, s.claimUAM(ctx, uam, claimNote(req))...)
	}
	return out
}

func (s *SentinelOne) claimGroup(ctx context.Context, items []Alert, p, status, note string) []CloseResult {
	ids := make([]string, 0, len(items))
	for _, a := range items {
		ids = append(ids, a.ID)
	}
	filter := M{"ids": ids}
	if _, err := s.c.do(ctx, "POST", p+"/incident", nil, M{"filter": filter, "data": M{"incidentStatus": status}}, nil); err != nil {
		return allWarn(items, "taken in the console only; SentinelOne status was not changed: "+err.Error())
	}
	if note != "" {
		if _, err := s.c.do(ctx, "POST", p+"/notes", nil, M{"filter": filter, "data": M{"text": note}}, nil); err != nil {
			return allWarn(items, "status set to In progress, but the note could not be added: "+err.Error())
		}
	}
	return allOK(items)
}
