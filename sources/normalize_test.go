package sources

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct {
		f        func(string) string
		in, want string
	}{
		{NormStatus, "OPEN", "Open"},
		{NormStatus, "active", "Active"},
		{NormStatus, "in_progress", "In progress"},
		{NormStatus, "IN_PROGRESS", "In progress"},
		{NormStatus, "mitigated_partially", "Mitigated partially"},
		{NormCategory, "LATERAL MOVEMENT", "Lateral movement"},
		{NormCategory, "COMMAND & CONTROL", "Command & control"},
		{NormCategory, "Firewall Deny", "Firewall deny"},
		{NormCategory, "Potential DNS Tunneling", "Potential DNS tunneling"},
		{NormCategory, "PUA", "PUA"},
		{NormCategory, "Trojan", "Trojan"},
		{NormCategory, "Authentication, Suspicious Activity", "Authentication, Suspicious activity"},
		{NormCategory, "STAR / Custom Rule", "STAR / Custom rule"},
		{NormCategory, "malicious_powershell", "Malicious powershell"},
		{NormCategory, "Suspicious PowerShell Usage", "Suspicious PowerShell usage"},
		{NormCategory, "BOTNET ACTIVITY", "Botnet activity"},
		{NormCategory, "", ""},
	}
	for _, c := range cases {
		if got := c.f(c.in); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}
