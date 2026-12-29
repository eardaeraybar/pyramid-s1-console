package sources

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Storyline events for SentinelOne records, read from the Singularity Data Lake with a PowerQuery
// through the long running query API (/sdl/v2/api/queries). It replaces Deep Visibility, which
// SentinelOne removes on 2027-02-15. A Viewer role may run it.

const sdlPath = "/sdl/v2/api/queries"

// eventCols: PowerQuery column -> header shown in the console.
var eventCols = [][2]string{
	{"event.time", "time"}, {"event.type", "type"}, {"src.process.name", "process"}, {"src.process.cmdline", "command line"},
	{"src.process.user", "user"}, {"tgt.process.name", "target process"}, {"tgt.process.cmdline", "target command line"},
	{"tgt.file.path", "file"}, {"src.ip.address", "source IP"}, {"dst.ip.address", "destination IP"},
	{"dst.port.number", "port"}, {"url.address", "URL"}, {"event.dns.request", "DNS request"}, {"registry.keyPath", "registry key"},
}

const eventLimit = 500

// sdl runs one PowerQuery and returns column names and rows. The query is deleted afterwards.
func (s *SentinelOne) sdl(ctx context.Context, pq string, from, to time.Time) ([]string, [][]any, bool, error) {
	h, err := s.c.auth()
	if err != nil {
		return nil, nil, false, err
	}
	tok := strings.TrimPrefix(h["Authorization"], "ApiToken ")
	hdr := map[string]string{"Authorization": "Bearer " + tok} // this API takes the same token as Bearer
	body := M{"queryType": "PQ", "tenant": true, "startTime": from.UTC().Format(time.RFC3339), "endTime": to.UTC().Format(time.RFC3339),
		"pq": M{"query": pq, "resultType": "TABLE"}}
	res, err := s.c.do(ctx, "POST", sdlPath, nil, body, hdr)
	if err != nil {
		return nil, nil, false, err
	}
	m, _ := res.(M)
	id := str(m, "id")
	if id != "" {
		defer func() { // free the query on the server, even when this request was cancelled
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s.c.do(c, "DELETE", sdlPath+"/"+url.PathEscape(id), nil, nil, hdr)
		}()
	}
	for {
		done, _ := num(m, "stepsCompleted")
		total, _ := num(m, "stepsTotal")
		if total == 0 || done >= total {
			break
		}
		select {
		case <-ctx.Done():
			return nil, nil, false, ctx.Err()
		case <-time.After(700 * time.Millisecond):
		}
		r, err := s.c.do(ctx, "GET", sdlPath+"/"+url.PathEscape(id), url.Values{"lastStepSeen": {fmt.Sprint(done)}}, nil, hdr)
		if err != nil {
			return nil, nil, false, err
		}
		m, _ = r.(M)
	}
	data := obj(m, "data")
	var cols []string
	for _, c := range arr(data, "columns") {
		cols = append(cols, str(c.(M), "name"))
	}
	var rows [][]any
	for _, r := range arr(data, "values") {
		if row, ok := r.([]any); ok {
			rows = append(rows, row)
		}
	}
	return cols, rows, data["partialResultsDueToTimeLimit"] == true, nil
}

// storylines returns the storyline ids of a record and the time window to search.
func (s *SentinelOne) storylines(ctx context.Context, a Alert) ([]string, time.Time, time.Time) {
	var ids []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		for _, x := range ids {
			if x == v {
				return
			}
		}
		if v != "" && !strings.ContainsAny(v, `"\`) {
			ids = append(ids, v)
		}
	}
	raw, _ := a.Raw.(M)
	if isUnified(a) {
		add(str(raw, "storylineId"))
		// the alert's process has its own storyline id (the alert-level one is the correlation id)
		if m, err := s.gql(ctx, `query($id: ID!) { alert(id: $id) { rawData } }`, M{"id": a.ID}); err == nil {
			if rd, ok := obj(m, "alert")["rawData"].(M); ok {
				add(str(obj(obj(rd, "process"), "xattributes"), "storyline_id"))
				add(str(obj(rd, "metadata"), "correlation_uid"))
			}
		}
	} else {
		add(str(obj(raw, "threatInfo"), "storyline"))
	}
	first, _ := time.Parse(time.RFC3339, a.FirstSeen)
	last, _ := time.Parse(time.RFC3339, a.LastSeen)
	if first.IsZero() {
		first = time.Now().Add(-24 * time.Hour)
	}
	if last.Before(first) {
		last = first
	}
	from, to := first.Add(-time.Hour), last.Add(time.Hour)
	if to.Sub(from) > 7*24*time.Hour { // keep the query small: the week after the first event
		to = from.Add(7 * 24 * time.Hour)
	}
	if now := time.Now(); to.After(now) {
		to = now
	}
	return ids, from, to
}

func (s *SentinelOne) Events(ctx context.Context, a Alert) Detail {
	var d Detail
	if isStar(a) {
		d.add("Storyline events", "text", "events", "Legacy STAR alerts carry no storyline id.")
		return d
	}
	ids, from, to := s.storylines(ctx, a)
	if len(ids) == 0 {
		d.add("Storyline events", "text", "events", "This record has no storyline id, so there are no events to search.")
		return d
	}
	var cols []string
	for _, c := range eventCols {
		cols = append(cols, c[0])
	}
	pq := fmt.Sprintf(`src.process.storyline.id in ("%s") | columns %s | sort -event.time | limit %d`,
		strings.Join(ids, `","`), strings.Join(cols, ", "), eventLimit)
	names, rows, partial, err := s.sdl(ctx, pq, from, to)
	if err != nil {
		d.err("Storyline events (Data Lake)", err)
		return d
	}
	via := ""
	// A pre-execution (static) detection's storyline has no events of its own: the events belong
	// to the process that wrote the file. Find those storylines by the file's SHA1 on this host.
	if sha1, _ := a.Extra["sha1"].(string); len(rows) == 0 && isHex40(sha1) && safePQ(a.Host) {
		fq := fmt.Sprintf(`endpoint.name = "%s" and (tgt.file.sha1 = "%s" or src.process.image.sha1 = "%s" or tgt.process.image.sha1 = "%s") | group n=count() by src.process.storyline.id | sort -n | limit 5`,
			a.Host, sha1, sha1, sha1)
		_, srows, _, ferr := s.sdl(ctx, fq, from, to)
		var more []string
		for _, r := range srows {
			if len(r) > 0 {
				if v, ok := r[0].(string); ok && safePQ(v) && v != "" {
					more = append(more, v)
				}
			}
		}
		if ferr == nil && len(more) > 0 {
			pq = fmt.Sprintf(`src.process.storyline.id in ("%s") | columns %s | sort -event.time | limit %d`,
				strings.Join(more, `","`), strings.Join(cols, ", "), eventLimit)
			if n2, r2, p2, err2 := s.sdl(ctx, pq, from, to); err2 == nil {
				names, rows, partial = n2, r2, p2
				via = fmt.Sprintf("The threat's storyline %s has no events (pre-execution detection); showing the storyline(s) that touched the file (SHA1 %s) on %s: ", strings.Join(ids, ", "), sha1, a.Host)
				ids = more
			}
		}
	}
	header := map[string]string{}
	for _, c := range eventCols {
		header[c[0]] = c[1]
	}
	var table []any
	for _, r := range rows {
		row := M{}
		for i, v := range r {
			if i >= len(names) || v == nil || v == "" {
				continue
			}
			k := first(header[names[i]], names[i])
			if names[i] == "event.time" {
				if ms, ok := num(M{"t": v}, "t"); ok {
					v = time.UnixMilli(ms).UTC().Format(time.RFC3339)
				}
			}
			row[k] = v
		}
		table = append(table, row)
	}
	info := via + fmt.Sprintf("Storyline %s · %s – %s · %d event(s)", strings.Join(ids, ", "),
		from.UTC().Format("2006-01-02 15:04"), to.UTC().Format("2006-01-02 15:04 UTC"), len(rows))
	if len(rows) >= eventLimit {
		info += fmt.Sprintf(" (first %d, newest first)", eventLimit)
	}
	if partial {
		info += " · partial: the Data Lake query hit its time limit"
	}
	if len(rows) == 0 {
		info += ". Nothing found: the events may be older than the Data Lake retention."
	}
	d.add("Storyline events", "text", "events", info)
	if len(table) > 0 {
		var order []string
		for _, c := range eventCols {
			order = append(order, c[1])
		}
		d.Sections = append(d.Sections, Section{Title: "Storyline events (Data Lake)", Kind: "table", Tab: "events", Data: table, Cols: order})
	}
	return d
}

// ocsfSections adds readable parts of a unified alert's OCSF record to the detail panel.
func ocsfSections(d *Detail, rd M) {
	fi := obj(rd, "finding_info")
	var attacks []any
	for _, x := range arr(fi, "attacks") {
		at, _ := x.(M)
		ta, te := obj(at, "tactic"), obj(at, "technique")
		attacks = append(attacks, M{"tactic": strings.TrimSpace(str(ta, "name") + " " + str(ta, "uid")),
			"technique": strings.TrimSpace(str(te, "name") + " " + str(te, "uid")), "link": str(te, "src_url")})
	}
	if len(attacks) > 0 {
		d.Sections = append(d.Sections, Section{Title: "MITRE ATT&CK", Kind: "table", Tab: "analysis", Data: attacks, Cols: []string{"tactic", "technique", "link"}})
	}
	var obs []any
	for _, x := range arr(fi, "related_events") {
		ev, _ := x.(M)
		for _, y := range arr(ev, "observables") {
			o, _ := y.(M)
			obs = append(obs, M{"event": str(ev, "type"), "field": str(o, "name"), "type": str(o, "type"), "value": fmt.Sprint(o["value"])})
		}
	}
	if len(obs) > 0 {
		d.Sections = append(d.Sections, Section{Title: "Observables", Kind: "table", Tab: "analysis", Data: obs, Cols: []string{"event", "field", "type", "value"}})
	}
	var tree []any
	for _, x := range arr(rd, "evidences") {
		p := obj(obj(x, "actor"), "process")
		for depth := 0; p != nil && depth < 12; depth++ {
			f := obj(p, "file")
			sha1 := ""
			for _, h := range arr(f, "hashes") {
				if hm, _ := h.(M); str(hm, "algorithm") == "SHA-1" {
					sha1 = str(hm, "value")
				}
			}
			tree = append(tree, M{"level": depth, "process": first(str(p, "name"), str(f, "name")), "command line": str(p, "cmd_line"),
				"path": str(f, "path"), "publisher": str(f, "company_name"), "sha1": sha1, "integrity": str(p, "integrity")})
			p = obj(p, "parent_process")
		}
		if len(tree) > 0 {
			break // the first evidence chain: the alert's actor and its parents
		}
	}
	if len(tree) > 0 {
		d.Sections = append(d.Sections, Section{Title: "Process tree (actor and parents)", Kind: "table", Tab: "analysis", Data: tree,
			Cols: []string{"level", "process", "command line", "path", "publisher", "sha1", "integrity"}})
	}
	d.add("OCSF record", "object", "detail", rd)
}

func isHex40(v string) bool {
	if len(v) != 40 {
		return false
	}
	for _, c := range strings.ToLower(v) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// safePQ: a value that can be put inside a double-quoted PowerQuery string as it is.
func safePQ(v string) bool { return v != "" && !strings.ContainsAny(v, "\"\\\n\r") }
