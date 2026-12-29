package main

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

func TestTaskXML(t *testing.T) {
	for when, want := range map[string]string{"logon": "InteractiveToken", "boot": "Password"} {
		x := taskXML(`C:\R&D\pyramid.exe`, `C:\R&D\config.json`, `CORP\analyst`, when, time.Now())
		var v struct {
			Command   string `xml:"Actions>Exec>Command"`
			Arguments string `xml:"Actions>Exec>Arguments"`
			Logon     string `xml:"Principals>Principal>LogonType"`
		}
		// Go only decodes UTF-8; the file itself is written as UTF-16
		if err := xml.Unmarshal([]byte(strings.Replace(x, "UTF-16", "UTF-8", 1)), &v); err != nil {
			t.Fatal(err)
		}
		if v.Command != `C:\R&D\pyramid.exe` || v.Arguments != `-background -config "C:\R&D\config.json"` || v.Logon != want {
			t.Errorf("%s: %+v", when, v)
		}
	}
}
