package sources

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// closedMax caps what ClosedSince reads per site and endpoint.
const closedMax = 5000

// ClosedSince lists the records resolved since from. SentinelOne has no "resolved at" field:
// updatedAt is the last change of any kind, which for a record nobody touched afterwards is the
// moment it was resolved. A record that already existed at from may have been resolved earlier and
// only edited since, so for those the status change is looked up in the alert history.
func (s *SentinelOne) ClosedSince(ctx context.Context, from time.Time, skip func(string) bool) ([]ClosedAlert, []string, error) {
	if st := strings.ToLower(s.statuses()); st == "" || strings.Contains(","+strings.ReplaceAll(st, " ", "")+",", ",resolved,") {
		return nil, nil, nil // resolved records are part of the open list here: nothing leaves it
	}
	var ids []string
	for _, x := range strings.Split(s.cfg.SiteIDs, ",") {
		if x = strings.TrimSpace(x); x != "" {
			ids = append(ids, x)
		}
	}
	if len(ids) == 0 {
		return s.closedScope(ctx, from, "", skip)
	}
	names := s.siteNames(ctx)
	var out []ClosedAlert
	var notes []string
	for _, id := range ids {
		name := first(names[id], "site "+id)
		if skip(name) {
			continue
		}
		l, n, err := s.closedScope(context.WithValue(ctx, siteCtx{}, id), from, name, skip)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, l...)
		for _, x := range n {
			notes = append(notes, name+": "+x)
		}
	}
	return out, notes, nil
}

func (s *SentinelOne) closedScope(ctx context.Context, from time.Time, site string, skip func(string) bool) ([]ClosedAlert, []string, error) {
	q := s.scope(ctx)
	for k, v := range map[string]string{
		"limit": "1000", "sortBy": "updatedAt", "sortOrder": "desc",
		"incidentStatuses": "resolved", "updatedAt__gte": from.UTC().Format(time.RFC3339),
	} {
		q.Set(k, v)
	}
	items, total, more, err := s.pagedN(ctx, s1+"/threats", q, closedMax)
	if err != nil {
		return nil, nil, err
	}
	var notes []string
	if more {
		notes = append(notes, truncMsg("closed threats", len(items), total, closedMax))
	}
	list := make([]Alert, 0, len(items))
	for _, x := range items {
		if t, ok := x.(M); ok {
			list = append(list, s.mapThreat(t))
		}
	}
	if s.unifiedOn() {
		known := make(map[string]*Alert, len(list))
		for i := range list {
			known[list[i].ID] = &list[i]
		}
		uam, tr, err := s.queryUnified(ctx, known, []any{
			M{"fieldId": "status", "stringIn": M{"values": []string{"RESOLVED"}}},
			M{"fieldId": "updatedAt", "dateTimeRange": M{"start": from.UnixMilli(), "startInclusive": true}},
		}, closedMax, false)
		if err != nil {
			return nil, nil, err
		}
		list, notes = append(list, uam...), append(notes, tr...)
	}
	var out []ClosedAlert
	for _, a := range list {
		if a.Site == "" {
			a.Site = site
		}
		if skip(a.Site) {
			continue
		}
		raw, _ := a.Raw.(M)
		upd := a.LastSeen // threats: updatedAt
		if isUnified(a) {
			upd = toISO(str(raw, "updatedAt"))
		}
		at, err := time.Parse(time.RFC3339, upd)
		if err != nil {
			continue
		}
		if created, err := time.Parse(time.RFC3339, a.FirstSeen); uamID(a) != "" && (err != nil || created.Before(from)) {
			t, err := s.resolvedAt(ctx, uamID(a))
			if err != nil {
				return nil, nil, err
			}
			if !t.IsZero() {
				if t.Before(from) {
					continue // resolved before the period, only edited in it
				}
				at = t
			}
		}
		Normalize(&a)
		out = append(out, ClosedAlert{Alert: a, At: at})
	}
	return out, notes, nil
}

// resolvedAt is the time of the last status change in a unified alert's history (zero = none found).
func (s *SentinelOne) resolvedAt(ctx context.Context, id string) (time.Time, error) {
	m, err := s.gql(ctx, `query($id: ID!) { alertHistory(alertId: $id, first: 100) { edges { node { createdAt eventType } } } }`, M{"id": id})
	if err != nil {
		return time.Time{}, fmt.Errorf("alert history: %w", err)
	}
	var last time.Time
	for _, e := range arr(obj(m, "alertHistory"), "edges") {
		n := obj(e, "node")
		if str(n, "eventType") != "STATUS" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, str(n, "createdAt")); err == nil && t.After(last) {
			last = t
		}
	}
	return last, nil
}
