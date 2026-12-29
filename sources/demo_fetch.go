package sources

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"
)

// Demo: fetch threat file (ready a few seconds after the request; dc01 stays offline).

func (d *Demo) CanFetchFile(a Alert) bool { return !isUnified(a) && !isStar(a) }

func (d *Demo) FetchFile(_ context.Context, a Alert, password, _ string) (string, error) {
	if err := CheckFetchPassword(password); err != nil {
		return "", err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fetched == nil {
		d.fetched = map[string]time.Time{}
	}
	d.fetched[a.UID] = time.Now()
	return "", nil
}

func (d *Demo) FetchedFile(_ context.Context, a Alert) (FetchedFile, error) {
	d.mu.Lock()
	at, ok := d.fetched[a.UID]
	d.mu.Unlock()
	if !ok || time.Since(at) < 3*time.Second || (a.AgentOnline != nil && !*a.AgentOnline) {
		return FetchedFile{}, ErrNotReady
	}
	name := a.Title
	if f := strings.Fields(name); len(f) > 0 {
		name = f[0]
	}
	return FetchedFile{Name: SafeFileName(name) + ".zip", URL: "demo://" + a.UID}, nil
}

func (d *Demo) DownloadFetched(_ context.Context, f FetchedFile) ([]byte, error) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create("README.txt")
	fmt.Fprintf(w, "Pyramid demo: a stand-in for %s (no real file)\n", f.Name)
	zw.Close()
	return b.Bytes(), nil
}
