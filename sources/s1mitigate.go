package sources

import (
	"context"
	"fmt"
	"strings"
)

// Mitigator is implemented by sources that can run endpoint mitigation on a record (kill,
// quarantine...). It acts on the endpoint, so the console offers it for one record at a time.
type Mitigator interface {
	// MitigationActions lists the actions possible for this record (empty = none).
	MitigationActions(a Alert) []Option
	// Mitigate runs one action on one record and adds the note to it. A warning means the
	// action was sent but something after it (the note) failed.
	Mitigate(ctx context.Context, a Alert, action, note string) (warning string, err error)
}

// s1Mitigations: console id -> SentinelOne action path, label. Rollback is left out on purpose
// (it restores files from VSS snapshots on the whole endpoint).
var s1Mitigations = []struct{ id, path, text string }{
	{"kill", "kill", "Kill: stop the threat's processes"},
	{"quarantine", "quarantine", "Quarantine: encrypt and move the threat's files"},
	{"remediate", "remediate", "Remediate: undo the changes the threat made"},
	{"unquarantine", "un-quarantine", "Un-quarantine: restore quarantined files"},
}

var s1MitigationOptions = func() []Option {
	out := make([]Option, 0, len(s1Mitigations))
	for _, m := range s1Mitigations {
		out = append(out, Option{ID: m.id, Text: m.text})
	}
	return out
}()

// MitigationActions: only threats (EDR detections with files and processes) can be mitigated;
// STAR and other unified alerts have no threat object.
func (s *SentinelOne) MitigationActions(a Alert) []Option {
	if isUnified(a) || isStar(a) {
		return nil
	}
	return s1MitigationOptions
}

func (s *SentinelOne) Mitigate(ctx context.Context, a Alert, action, note string) (string, error) {
	if isUnified(a) || isStar(a) {
		return "", fmt.Errorf("only SentinelOne threats can be mitigated")
	}
	path := ""
	for _, m := range s1Mitigations {
		if m.id == action {
			path = m.path
		}
	}
	if path == "" {
		return "", fmt.Errorf("unknown mitigation %q", action)
	}
	filter := M{"ids": []string{a.ID}}
	res, err := s.c.do(ctx, "POST", s1+"/threats/mitigate/"+path, nil, M{"filter": filter}, nil)
	if err != nil {
		return "", err
	}
	if affected(res) == 0 {
		return "", fmt.Errorf("SentinelOne accepted 0 threats for %s (the action may not apply to this threat's state)", action)
	}
	if strings.TrimSpace(note) != "" {
		if _, err := s.c.do(ctx, "POST", s1+"/threats/notes", nil, M{"filter": filter, "data": M{"text": note}}, nil); err != nil {
			return "the action was sent, but the note could not be added: " + err.Error(), nil
		}
	}
	return "", nil
}
