package sources

import (
	"strings"
	"unicode"
)

// Display normalisation for list fields, so every product looks the same in the UI:
// status and category are shown in sentence case ("In progress", "Lateral movement").
// Raw source values are untouched in Alert.Raw and in the detail views.

var statusText = map[string]string{
	"open": "Open", "closed": "Closed", "hidden": "Hidden", "active": "Active", "inactive": "Inactive",
	"fixed": "Fixed", "unresolved": "Unresolved", "in_progress": "In progress", "resolved": "Resolved",
	"new": "New", "not_mitigated": "Not mitigated", "marked_as_benign": "Marked as benign", "filtered": "Filtered", "triaged": "Triaged",
}

// acronyms stay upper case even when the source sends the whole value in capitals.
var acronyms = map[string]bool{
	"AD": true, "API": true, "AV": true, "C2": true, "CNC": true, "DGA": true, "DNS": true, "DOS": true, "EDR": true,
	"FTP": true, "HTTP": true, "HTTPS": true, "ICMP": true, "IDS": true, "IOC": true, "IP": true, "IPS": true,
	"LDAP": true, "MFA": true, "NTLM": true, "PUA": true, "PUP": true, "RAT": true, "RDP": true, "RPC": true,
	"SMB": true, "SMTP": true, "SQL": true, "SSH": true, "SSL": true, "STAR": true, "TCP": true, "TLS": true, "UDP": true,
	"URL": true, "USB": true, "VPN": true, "WMI": true, "XSS": true,
}

// Normalize rewrites the display fields of a list record in place.
func Normalize(a *Alert) {
	a.Status = NormStatus(a.Status)
	a.Mitigation = NormStatus(a.Mitigation)
	a.Category = NormCategory(a.Category)
}

func NormStatus(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	k := strings.ToLower(strings.NewReplacer(" ", "_", "-", "_").Replace(s))
	if t, ok := statusText[k]; ok {
		return t
	}
	return sentence(strings.ReplaceAll(strings.ReplaceAll(s, "_", " "), "-", " "))
}

func NormCategory(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "_", " "))
	if s == "" {
		return s
	}
	// Categories may be joined with ", " or (S1 STAR) " / ". Each part starts upper case.
	parts := strings.Split(s, ", ")
	for i, p := range parts {
		sub := strings.Split(p, " / ")
		for j, q := range sub {
			sub[j] = sentence(q)
		}
		parts[i] = strings.Join(sub, " / ")
	}
	return strings.Join(parts, ", ")
}

// sentence converts a phrase to sentence case. In mixed-case input, words that carry
// capitals after their first letter (DNS, PowerShell) are kept; in all-caps input only
// known acronyms are kept.
func sentence(s string) string {
	shouting := s == strings.ToUpper(s)
	words := strings.Fields(s)
	for i, w := range words {
		core := strings.TrimFunc(w, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		switch {
		case acronyms[strings.ToUpper(core)] && (shouting || core == strings.ToUpper(core)):
			words[i] = strings.Replace(w, core, strings.ToUpper(core), 1)
		case !shouting && hasInnerUpper(core):
			// keep as written
		default:
			words[i] = strings.ToLower(w)
		}
	}
	if len(words) > 0 {
		r := []rune(words[0])
		for k, c := range r {
			if unicode.IsLetter(c) {
				r[k] = unicode.ToUpper(c)
				break
			}
		}
		words[0] = string(r)
	}
	return strings.Join(words, " ")
}

func hasInnerUpper(w string) bool {
	for i, r := range []rune(w) {
		if i > 0 && unicode.IsUpper(r) {
			return true
		}
	}
	return false
}
