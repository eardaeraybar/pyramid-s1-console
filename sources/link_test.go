package sources

import "testing"

func TestLinkTemplate(t *testing.T) {
	c := &client{ui: "https://s1.example.com"}
	def := c.ui + "/incidents/alerts"
	cases := []struct{ tpl, id, want string }{
		{"", "42", def},
		{"{ui}/incidents/alerts/{id}", "a/b c", "https://s1.example.com/incidents/alerts/a%2Fb%20c"},
		{"https://other.example.com/x?id={id}", "7", "https://other.example.com/x?id=7"},
		{"javascript:alert({id})", "1", ""},
		{"{id}", "1", ""},
	}
	for _, x := range cases {
		if got := c.link(x.tpl, def, x.id); got != x.want {
			t.Errorf("link(%q, %q) = %q, want %q", x.tpl, x.id, got, x.want)
		}
	}
}

func TestFetchHelpers(t *testing.T) {
	for p, ok := range map[string]bool{"Abcdefgh12!": true, "abcdefgh12!": false, "ABCDEFGH12!": false, "Abcdefghij!": false, "Abcdefgh123": false, "Ab1!": false, "Pyr-abcDEF2345xy7a!": true} {
		if (CheckFetchPassword(p) == nil) != ok {
			t.Errorf("%q: want ok=%v", p, ok)
		}
	}
	for in, want := range map[string]string{`a"b;c.zip`: "a_b_c.zip", "../../x.zip": "_.._x.zip", "": "threat-file", "dosya ş.zip": "dosya _.zip"} {
		if got := SafeFileName(in); got != want {
			t.Errorf("SafeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}
