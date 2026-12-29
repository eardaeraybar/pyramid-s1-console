package sources

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HTTPError is a non-2xx answer from a source API.
type HTTPError struct {
	Code int
	Msg  string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Code, e.Msg) }

func isHTTP(err error, code int) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Code == code
}

type client struct {
	base string
	ui   string
	tpl  string // link_template
	star string // star_link_template
	hc   *http.Client
	auth func() (map[string]string, error)
}

func newClient(c Config, auth func() (map[string]string, error)) (*client, error) {
	b := strings.TrimRight(strings.TrimSpace(c.URL), "/")
	u, err := url.Parse(b)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("invalid url: %q", c.URL)
	}
	if u.Scheme != "https" {
		fmt.Fprintf(os.Stderr, "warning: %s is not https; the API token is sent in clear text\n", b)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if !c.Verify() {
		tc.InsecureSkipVerify = true
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read ca_file: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no PEM certificates in ca_file: %s", c.CAFile)
		}
		tc.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tc
	tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 60
	}
	ui := strings.TrimRight(c.UIURL, "/")
	if ui == "" {
		ui = b
	}
	return &client{
		base: b,
		ui:   ui,
		tpl:  strings.TrimSpace(c.LinkTemplate),
		star: strings.TrimSpace(c.StarLinkTemplate),
		auth: auth,
		hc: &http.Client{
			Transport: tr,
			Timeout:   time.Duration(timeout) * time.Second,
			// redirects are not followed so the token never reaches another host
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// do takes a path or full URL. Returns decoded JSON (UseNumber), or nil if empty.
func (c *client) do(ctx context.Context, method, path string, q url.Values, body any, hdr map[string]string) (any, error) {
	full := path
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		full = c.base + path
	}
	if len(q) > 0 {
		sep := "?"
		if strings.Contains(full, "?") {
			sep = "&"
		}
		full += sep + strings.ReplaceAll(q.Encode(), "+", "%20")
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, full, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "pyramid/2")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	auth, err := c.auth()
	if err != nil {
		return nil, err
	}
	for k, v := range auth {
		req.Header.Set(k, v)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("connection error: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("read error: %v", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("HTTP %d: redirect not followed (Location: %s); check the url", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.StatusCode >= 400 {
		return nil, &HTTPError{Code: resp.StatusCode, Msg: trunc(apiMessage(data), 400)}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return trunc(string(data), 2000), nil
	}
	return v, nil
}

// apiMessage extracts a readable message from product error bodies.
func apiMessage(data []byte) string {
	var m M
	if json.Unmarshal(data, &m) == nil {
		for _, k := range []string{"message", "description", "detail", "error"} {
			if s := str(m, k); s != "" {
				if d := str(m, "details"); d != "" {
					return s + " — " + d
				}
				return s
			}
		}
		if errs, ok := m["errors"].([]any); ok && len(errs) > 0 {
			if e, ok := errs[0].(M); ok {
				return strings.TrimSpace(str(e, "title") + " " + str(e, "detail"))
			}
		}
	}
	return strings.TrimSpace(string(data))
}

func (c *client) getM(ctx context.Context, path string, q url.Values) (M, error) {
	v, err := c.do(ctx, "GET", path, q, nil, nil)
	if err != nil {
		return nil, err
	}
	m, ok := v.(M)
	if !ok {
		return nil, fmt.Errorf("unexpected response (not an object)")
	}
	return m, nil
}

func (c *client) getA(ctx context.Context, path string, q url.Values, hdr map[string]string) ([]any, error) {
	v, err := c.do(ctx, "GET", path, q, nil, hdr)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return []any{}, nil
	}
	a, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("unexpected response (not an array)")
	}
	return a, nil
}

// ---- JSON helpers ----

func obj(v any, k string) M {
	if m, ok := v.(M); ok {
		if x, ok := m[k].(M); ok {
			return x
		}
	}
	return M{}
}

func arr(v any, k string) []any {
	if m, ok := v.(M); ok {
		if x, ok := m[k].([]any); ok {
			return x
		}
	}
	return nil
}

func str(m M, k string) string {
	switch x := m[k].(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

func num(m M, k string) (int64, bool) {
	switch x := m[k].(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, true
		}
		if f, err := x.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(x), true
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
			return i, true
		}
	}
	return 0, false
}

func numOr(m M, k string, d int64) int64 {
	if v, ok := num(m, k); ok {
		return v
	}
	return d
}

func first(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func trunc(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func isIP(s string) bool { return net.ParseIP(strings.TrimSpace(s)) != nil }

// toISO converts epoch (s/ms) or a date string to UTC ISO-8601.
func toISO(v any) string {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return epochISO(i)
		}
	case float64:
		return epochISO(int64(x))
	case int64:
		return epochISO(x)
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return ""
		}
		for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(f, s); err == nil {
				return t.UTC().Format(time.RFC3339)
			}
		}
		return s
	}
	return ""
}

func epochISO(i int64) string {
	if i <= 0 {
		return ""
	}
	if i > 100_000_000_000 {
		return time.UnixMilli(i).UTC().Format(time.RFC3339)
	}
	return time.Unix(i, 0).UTC().Format(time.RFC3339)
}

// humanize turns epoch-ms fields whose key contains time/seen/date into readable dates.
func humanize(v any) any {
	switch x := v.(type) {
	case M:
		for k, val := range x {
			kl := strings.ToLower(k)
			if strings.Contains(kl, "time") || strings.Contains(kl, "seen") || strings.HasSuffix(kl, "date") {
				if n, ok := num(x, k); ok && n > 100_000_000_000 {
					x[k] = epochISO(n)
					continue
				}
			}
			x[k] = humanize(val)
		}
	case []any:
		for i := range x {
			x[i] = humanize(x[i])
		}
	}
	return v
}

func idList(v []any, max int) []string {
	var out []string
	for _, x := range v {
		var s string
		switch y := x.(type) {
		case json.Number:
			s = y.String()
		case M:
			s = str(y, "id")
		case string:
			s = y
		}
		if s != "" {
			out = append(out, s)
		}
		if len(out) >= max {
			break
		}
	}
	return out
}

// pick keeps only the given keys of an object (for table views).
func pick(m M, keys ...string) M {
	out := M{}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			out[k] = v
		}
	}
	return out
}

func without(m M, keys ...string) M {
	out := make(M, len(m))
	for k, v := range m {
		out[k] = v
	}
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

// par runs functions in parallel and waits for all of them.
func par(fns ...func()) {
	var wg sync.WaitGroup
	for _, f := range fns {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	wg.Wait()
}

func affected(v any) int64 {
	return numOr(obj(v, "data"), "affected", -1)
}

// ipList returns the distinct, non-empty IPs in v joined with ", " (at most 10).
func ipList(v []any) string {
	var out []string
	seen := map[string]bool{}
	for _, x := range v {
		ip := strings.TrimSpace(fmt.Sprint(x))
		if ip == "" || ip == "<nil>" || seen[ip] {
			continue
		}
		seen[ip] = true
		if out = append(out, ip); len(out) == 10 {
			break
		}
	}
	return strings.Join(out, ", ")
}

// link builds a record's console link: the configured template if there is one, else def.
// Only http(s) results are returned, so a bad template cannot produce a javascript: link.
func (c *client) link(tpl, def, id string) string {
	l := def
	if tpl != "" {
		l = strings.NewReplacer("{ui}", c.ui, "{id}", url.PathEscape(id)).Replace(tpl)
	}
	if u, err := url.Parse(l); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return l
}
