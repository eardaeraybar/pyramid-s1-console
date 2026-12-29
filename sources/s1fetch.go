package sources

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"
)

// FileFetcher is implemented by sources that can have an endpoint upload a threat's file
// (SentinelOne "Fetch Threat File"). The agent uploads the file as a password-protected zip to
// the product's cloud; it can be downloaded once the upload is done.
type FileFetcher interface {
	// CanFetchFile: the record has a file the agent can upload.
	CanFetchFile(a Alert) bool
	// FetchFile asks the agent to upload the file, zipped with password, and adds note to the record.
	// A warning means the request was sent but the note failed.
	FetchFile(ctx context.Context, a Alert, password, note string) (warning string, err error)
	// FetchedFile reports the uploaded file; ErrNotReady while there is none (yet).
	FetchedFile(ctx context.Context, a Alert) (FetchedFile, error)
	// DownloadFetched downloads the uploaded zip (at most MaxFetchedSize bytes).
	DownloadFetched(ctx context.Context, f FetchedFile) ([]byte, error)
}

// FetchedFile is an uploaded threat file in the product's cloud.
type FetchedFile struct {
	Name string `json:"file_name"`
	URL  string `json:"-"` // never sent to the browser: it may carry a signature
}

// ErrNotReady: no uploaded file for the record (not requested, or the agent has not uploaded it yet).
var ErrNotReady = errors.New("no uploaded file yet")

// MaxFetchedSize caps a downloaded zip (SentinelOne fetches files up to a few tens of MB).
const MaxFetchedSize = 200 << 20

// CheckFetchPassword applies SentinelOne's rule for the zip password: 10+ characters with an
// upper-case letter, a lower-case letter, a digit and a special character, no spaces.
func CheckFetchPassword(p string) error {
	var up, low, dig, sp bool
	for _, r := range p {
		switch {
		case unicode.IsSpace(r):
			return fmt.Errorf("the password must not contain spaces")
		case unicode.IsUpper(r):
			up = true
		case unicode.IsLower(r):
			low = true
		case unicode.IsDigit(r):
			dig = true
		default:
			sp = true
		}
	}
	if n := len([]rune(p)); n < 10 || n > 128 || !up || !low || !dig || !sp {
		return fmt.Errorf("the password needs 10-128 characters with an upper-case letter, a lower-case letter, a digit and a special character")
	}
	return nil
}

// CanFetchFile: threats only; STAR and other unified alerts have no threat file.
func (s *SentinelOne) CanFetchFile(a Alert) bool { return !isUnified(a) && !isStar(a) }

func (s *SentinelOne) FetchFile(ctx context.Context, a Alert, password, note string) (string, error) {
	if !s.CanFetchFile(a) {
		return "", fmt.Errorf("only SentinelOne threats have a file to fetch")
	}
	if err := CheckFetchPassword(password); err != nil {
		return "", err
	}
	filter := M{"ids": []string{a.ID}}
	res, err := s.c.do(ctx, "POST", s1+"/threats/fetch-file", nil, M{"filter": filter, "data": M{"password": password}}, nil)
	if err != nil {
		return "", err
	}
	if affected(res) == 0 {
		return "", fmt.Errorf("SentinelOne accepted 0 threats (the agent may be offline or the file may no longer exist)")
	}
	if strings.TrimSpace(note) != "" {
		if _, err := s.c.do(ctx, "POST", s1+"/threats/notes", nil, M{"filter": filter, "data": M{"text": note}}, nil); err != nil {
			return "the request was sent, but the note could not be added: " + err.Error(), nil
		}
	}
	return "", nil
}

func (s *SentinelOne) FetchedFile(ctx context.Context, a Alert) (FetchedFile, error) {
	if !s.CanFetchFile(a) {
		return FetchedFile{}, fmt.Errorf("only SentinelOne threats have a file to fetch")
	}
	// The agent's upload is attached to the "uploaded a threat file" activity (type 86): its
	// downloadUrl is a console path. Only that counts as fetched.
	act, err := s.c.getM(ctx, s1+"/activities", url.Values{
		"threatIds": {a.ID}, "activityTypes": {"86"}, "sortBy": {"createdAt"}, "sortOrder": {"desc"}, "limit": {"1"},
	})
	if err != nil {
		return FetchedFile{}, err
	}
	if list, _ := act["data"].([]any); len(list) > 0 {
		d, _ := list[0].(map[string]any)
		dd := obj(d, "data")
		if u := str(dd, "downloadUrl"); strings.HasPrefix(u, "/") {
			name := SafeFileName(first(str(dd, "fileDisplayName"), path.Base(u)))
			if !strings.HasSuffix(strings.ToLower(name), ".zip") {
				name += ".zip"
			}
			return FetchedFile{Name: name, URL: s1 + u}, nil
		}
	}
	// Not /threats/{id}/download-from-cloud: that is SentinelOne's own cloud sample of the binary,
	// zipped with a password Pyramid does not know, and it exists without any fetch request.
	return FetchedFile{}, ErrNotReady
}

// fetchHC downloads from other hosts (signed cloud-storage links): no token is sent there.
var fetchHC = &http.Client{Timeout: 10 * time.Minute}

func (s *SentinelOne) DownloadFetched(ctx context.Context, f FetchedFile) ([]byte, error) {
	full := f.URL
	if !strings.HasPrefix(full, "https://") && !strings.HasPrefix(full, "http://") {
		full = s.c.base + "/" + strings.TrimPrefix(full, "/")
	}
	u, err := url.Parse(full)
	if err != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("unexpected download link from SentinelOne")
	}
	base, _ := url.Parse(s.c.base)
	req, err := http.NewRequestWithContext(ctx, "GET", full, nil)
	if err != nil {
		return nil, err
	}
	hc := fetchHC
	if base != nil && strings.EqualFold(u.Host, base.Host) {
		// the console itself: authenticated, redirects not followed (see client)
		auth, err := s.c.auth()
		if err != nil {
			return nil, err
		}
		for k, v := range auth {
			req.Header.Set(k, v)
		}
		hc = s.c.hc
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("download: connection error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("download: HTTP %d: %s", resp.StatusCode, trunc(apiMessage(b), 300))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxFetchedSize+1))
	if err != nil {
		return nil, fmt.Errorf("download: read error: %v", err)
	}
	if len(b) > MaxFetchedSize {
		return nil, fmt.Errorf("download: the file is larger than %d MB", MaxFetchedSize>>20)
	}
	return b, nil
}

// SafeFileName keeps a file name usable on Windows and in a Content-Disposition header.
func SafeFileName(n string) string {
	var b strings.Builder
	for _, r := range n {
		switch {
		case r < 32 || r > 126 || strings.ContainsRune(`<>:"/\|?*;`, r):
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ". ")
	if len(out) > 120 {
		out = out[len(out)-120:]
	}
	if out == "" {
		out = "threat-file"
	}
	return out
}
