package main

import (
	"fmt"
	"strconv"
	"unicode/utf8"
)

// CloseGuardConfig asks for a written justification and a typed record count before a close
// that is hard to undo at scale: closes in the source systems cannot be reverted from here.
type CloseGuardConfig struct {
	// BulkThreshold: closing this many records or more at once is guarded. 0 = off. Default 10.
	BulkThreshold *int `json:"bulk_threshold"`
	// Critical: any critical record in the close is guarded. Default true.
	Critical *bool `json:"critical"`
	// MinNote: characters the justification needs; 0 = the note is optional. Default 0.
	MinNote *int `json:"min_note"`
}

// GuardRules is the resolved configuration, also sent to the UI.
type GuardRules struct {
	BulkThreshold int  `json:"bulk_threshold"`
	Critical      bool `json:"critical"`
	MinNote       int  `json:"min_note"`
}

func (c CloseGuardConfig) rules() GuardRules {
	g := GuardRules{BulkThreshold: 10, Critical: true, MinNote: 0}
	if c.BulkThreshold != nil {
		g.BulkThreshold = max(0, *c.BulkThreshold)
	}
	if c.Critical != nil {
		g.Critical = *c.Critical
	}
	if c.MinNote != nil {
		g.MinNote = min(max(0, *c.MinNote), 2000)
	}
	return g
}

// guarded reports why a close of n records needs extra confirmation ("" = it does not).
func (g GuardRules) guarded(n int, anyCritical bool) string {
	switch {
	case g.BulkThreshold > 0 && n >= g.BulkThreshold:
		return fmt.Sprintf("closing %d records at once (limit %d)", n, g.BulkThreshold)
	case g.Critical && anyCritical:
		return "the close includes a critical record"
	}
	return ""
}

// check returns an error when a guarded close lacks the justification or the typed count.
func (g GuardRules) check(n int, anyCritical bool, note, confirm string) error {
	why := g.guarded(n, anyCritical)
	if why == "" {
		return nil
	}
	if g.MinNote > 0 && utf8.RuneCountInString(note) < g.MinNote {
		return fmt.Errorf("extra confirmation needed (%s): write a justification of at least %d characters", why, g.MinNote)
	}
	if confirm != strconv.Itoa(n) {
		return fmt.Errorf("extra confirmation needed (%s): type the number of records, %d, to confirm", why, n)
	}
	return nil
}
