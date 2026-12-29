package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigErrorPosition(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	bad := "{\n  \"sources\": {\n    \"sentinelone\": {\n      \"enabled\": false\n      \"url\": \"https://x\"\n    }\n  }\n}\n"
	if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadConfig(p)
	if err == nil || !strings.Contains(err.Error(), "line 5, column 7") || !strings.Contains(err.Error(), "missing comma at the end of line 4") {
		t.Fatalf("got %v", err)
	}
	os.WriteFile(p, []byte("{\n  \"port\": \"8765\"\n}"), 0o600)
	if _, err := loadConfig(p); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("type error without position: %v", err)
	}
}
