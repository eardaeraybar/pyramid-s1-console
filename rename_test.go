package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestLegacyTokenMoves(t *testing.T) {
	keyring.MockInit()
	if err := keyring.Set(krLegacyService, "s1", "tok"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got, err := getToken("s1"); err != nil || got != "tok" {
			t.Fatalf("getToken = %q, %v", got, err)
		}
	}
	if _, err := keyring.Get(krLegacyService, "s1"); err == nil {
		t.Error("legacy entry still present")
	}
	if err := deleteToken("s1"); err != nil {
		t.Error(err)
	}
	if _, err := getToken("s1"); err == nil {
		t.Error("token survived delete")
	}
}

func TestLegacyDataDirMoves(t *testing.T) {
	base := t.TempDir()
	old := filepath.Join(base, "soc-console")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "audit.log"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := userDataDir(base)
	if dir != filepath.Join(base, "pyramid") {
		t.Fatalf("dir = %s", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log")); err != nil {
		t.Error(err)
	}
	if userDataDir(base) != dir {
		t.Error("second call differs")
	}
}
