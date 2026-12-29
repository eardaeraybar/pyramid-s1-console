// Pyramid shows SentinelOne records in one UI,
// fetches their full details and closes them.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"pyramid/sources"
)

const version = "1.0.0"

type Config struct {
	Listen          string                    `json:"listen"`
	Port            int                       `json:"port"`
	RefreshInterval int                       `json:"refresh_interval"`
	UIUser          string                    `json:"ui_user"`
	UIPassword      string                    `json:"ui_password"`
	AuditLog        string                    `json:"audit_log"`
	OpenBrowser     *bool                     `json:"open_browser"`
	Sources         map[string]sources.Config `json:"sources"`
	// SLA deadlines per severity; omitted = defaultSLA(), {} = off.
	SLA    *SLAConfig   `json:"sla"`
	Notify NotifyConfig `json:"notify"`
	// CloseGuard: extra confirmation for bulk or critical closes.
	CloseGuard CloseGuardConfig `json:"close_guard"`
	// TestSites: sites whose records are test traffic (e.g. a breach-and-attack
	// simulation). They are listed, but get no SLA, send no notification and stay out of reports.
	TestSites []string `json:"test_sites"`
}

// defaultConfigPath: $PYRAMID_CONFIG (or the older $SOC_CONSOLE_CONFIG), next to the exe, then the user
// config folder. The working directory is not searched: a config found there could send the token to another host.
func defaultConfigPath() string {
	for _, k := range []string{"PYRAMID_CONFIG", "SOC_CONSOLE_CONFIG"} {
		if p := os.Getenv(k); p != "" {
			return p
		}
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "config.json")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(userDataDir(dir), "config.json")
	}
	return "config.json"
}

// userDataDir is <base>/pyramid. A directory from before the rename (soc-console), which also
// holds the audit log and history, is moved there once; if it can't be moved it is used as is.
func userDataDir(base string) string {
	dir, old := filepath.Join(base, "pyramid"), filepath.Join(base, "soc-console")
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		return dir
	}
	if _, err := os.Stat(old); err != nil {
		return dir
	}
	if err := os.Rename(old, dir); err != nil {
		return old
	}
	return dir
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(os.Stderr, "warning: %s is readable by other users; chmod 600 recommended\n", path)
		}
	}
	b = []byte(strings.TrimPrefix(string(b), "\ufeff")) // Notepad BOM
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON%s: %w", path, jsonWhere(b, err), err)
	}
	return &c, nil
}

// jsonWhere turns a JSON error's byte offset into " at line L, column C", with a hint for the most
// common hand-editing mistake: a missing comma, which is reported at the start of the next line.
func jsonWhere(b []byte, err error) string {
	var off int64
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		off = se.Offset
	case errors.As(err, &te):
		off = te.Offset
	default:
		return ""
	}
	if off > int64(len(b)) {
		off = int64(len(b))
	}
	before := b[:off]
	line := bytes.Count(before, []byte("\n")) + 1
	col := int(off) - bytes.LastIndexByte(before, '\n') - 1
	where := fmt.Sprintf(" at line %d, column %d", line, col)
	if se != nil && (strings.Contains(se.Error(), "after object key:value pair") || strings.Contains(se.Error(), "after array element")) {
		where += fmt.Sprintf(" (probably a missing comma at the end of line %d)", prevLine(before, line))
	}
	return where
}

// prevLine: the last line before the error that has something on it.
func prevLine(before []byte, line int) int {
	lines := bytes.Split(before, []byte("\n"))
	for i := len(lines) - 2; i >= 0; i-- {
		if len(bytes.TrimSpace(lines[i])) > 0 {
			return i + 1
		}
	}
	return line
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		if runtime.GOOS == "windows" && len(os.Args) == 1 {
			// keep the window open when started by double-click
			fmt.Fprintln(os.Stderr, "\nPress Enter to exit...")
			fmt.Scanln()
		}
		os.Exit(1)
	}
}

func run() error {
	cfgPath := flag.String("config", defaultConfigPath(), "configuration file")
	port := flag.Int("port", 0, "listen port (default 8765)")
	demo := flag.Bool("demo", false, "run with synthetic demo data")
	check := flag.Bool("check", false, "query each source once, print the result and exit")
	openB := flag.Bool("open", runtime.GOOS == "windows", "open the browser on start")
	setTok := flag.String("set-token", "", "store an API token under NAME in the OS credential store")
	delTok := flag.String("delete-token", "", "delete a token from the OS credential store")
	showVer := flag.Bool("version", false, "print the version")
	testNotify := flag.Bool("test-notify", false, "send a test message to every configured webhook and exit")
	instTask := flag.String("install-task", "", "Windows: keep the console running from `logon` or boot, as a scheduled task")
	rmTask := flag.Bool("remove-task", false, "Windows: stop and remove that scheduled task")
	background := flag.Bool("background", false, "no window or browser; write messages to pyramid.log next to the config")
	flag.Parse()

	switch {
	case *showVer:
		fmt.Println("Pyramid v" + version)
		return nil
	case *setTok != "":
		return setToken(*setTok)
	case *delTok != "":
		return deleteToken(*delTok)
	case *instTask != "":
		return installTask(*instTask, *cfgPath)
	case *rmTask:
		return removeTask()
	}
	if *background {
		if err := toBackground(*cfgPath); err != nil {
			return err
		}
		*openB = false
	}

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if cfg == nil {
		cfg = &Config{}
	}

	var srcs []sources.Source
	if !*demo {
		for _, key := range sources.Keys {
			sc, ok := cfg.Sources[key]
			if !ok || !sc.On() || sc.URL == "" {
				continue
			}
			s, err := sources.New(key, sc, tokenFunc(sc))
			if err != nil {
				return err
			}
			srcs = append(srcs, s)
		}
	}
	// Synthetic data only on an explicit -demo: a missing or wrong config must never quietly show
	// made-up records that could be taken for real ones.
	if len(srcs) == 0 && !*demo {
		if cfg.Sources == nil {
			return fmt.Errorf("no config at %s, or it has no sources: copy config.example.json to config.json next to the program and fill in at least one source (-config <path> for another place)", absPath(*cfgPath))
		}
		return fmt.Errorf("no source is enabled in %s: every source is turned off (\"enabled\": false) or has no \"url\"", absPath(*cfgPath))
	}
	isDemo := *demo
	if isDemo {
		for _, k := range sources.Keys {
			srcs = append(srcs, sources.NewDemo(k))
		}
	}

	sla := defaultSLA()
	if cfg.SLA != nil {
		sla = *cfg.SLA
	}
	if err := sla.validate(); err != nil {
		return err
	}
	var notifier *Notifier
	if len(cfg.Notify.Webhooks) > 0 {
		if notifier, err = newNotifier(cfg.Notify); err != nil {
			return err
		}
	}
	if *testNotify {
		if notifier == nil {
			return fmt.Errorf("no webhooks in %s (notify.webhooks)", *cfgPath)
		}
		failed := false
		for _, h := range notifier.hooks {
			if err := notifier.sendTo(h.cfg.Name); err != nil {
				failed = true
				fmt.Printf("[FAIL] %-20s %v\n", h.cfg.Name, err)
			} else {
				fmt.Printf("[OK]   %-20s test message sent\n", h.cfg.Name)
			}
		}
		if failed {
			return fmt.Errorf("at least one webhook failed")
		}
		return nil
	}

	if *check {
		return runCheck(srcs)
	}

	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1"
	}
	p := *port
	if p == 0 {
		p = cfg.Port
	}
	if p == 0 {
		p = 8765
	}
	loopback := listen == "127.0.0.1" || listen == "localhost" || listen == "::1"
	if !loopback && cfg.UIPassword == "" {
		return fmt.Errorf("listen=%s is network-reachable; ui_password is required because the UI can close records", listen)
	}
	if !loopback {
		fmt.Fprintln(os.Stderr, "WARNING: the UI is network-reachable over plain HTTP; prefer 127.0.0.1")
	}
	user := cfg.UIUser
	if user == "" {
		user = "soc"
	}
	ps := strconv.Itoa(p)
	allowed := map[string]bool{"127.0.0.1:" + ps: true, "localhost:" + ps: true, "[::1]:" + ps: true}

	audit := cfg.AuditLog
	if audit == "" {
		audit = filepath.Join(filepath.Dir(*cfgPath), "audit.log")
	}
	claims := filepath.Join(filepath.Dir(audit), "claims.json")
	resolved := filepath.Join(filepath.Dir(audit), "resolved.jsonl")
	covered := filepath.Join(filepath.Dir(audit), "covered.json")
	if isDemo {
		audit, claims, resolved, covered = "", "", "", ""
	}

	hub := newHub(srcs, cfg.RefreshInterval, isDemo, audit, claims)
	hub.sla, hub.notifier, hub.resolvedPath = sla, notifier, resolved
	hub.setTestSites(cfg.TestSites)
	hub.coveredPath = covered
	hub.loadResolved()
	hub.loadCovered()
	if isDemo {
		hub.seedDemoHistory()
	}
	hub.start()

	srv := &http.Server{
		Addr: net.JoinHostPort(listen, ps),
		Handler: (&server{hub: hub, closeGuard: cfg.CloseGuard.rules(), allowedHosts: allowed, user: user, pass: cfg.UIPassword, info: map[string]any{
			"version": version, "config": absPath(*cfgPath), "audit_log": audit, "listen": net.JoinHostPort(listen, ps),
			"auth": cfg.UIPassword != "", "os": runtime.GOOS,
		}}).routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", srv.Addr, err)
	}
	host := listen
	if loopback {
		host = "127.0.0.1"
	}
	url := "http://" + net.JoinHostPort(host, ps) + "/"
	mode := ""
	if isDemo {
		mode = "  (DEMO)"
	}
	fmt.Printf("Pyramid v%s ready → %s%s\n", version, url, mode)
	if audit != "" {
		fmt.Printf("audit log: %s\n", audit)
	}
	fmt.Println("Press Ctrl+C to stop")
	if *openB && (cfg.OpenBrowser == nil || *cfg.OpenBrowser) {
		openURL(url)
	}

	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		<-ch
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runCheck(srcs []sources.Source) error {
	failed := false
	for _, s := range srcs {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		t0 := time.Now()
		res, err := s.List(ctx)
		list := res.Alerts
		cancel()
		if err != nil {
			failed = true
			fmt.Printf("[FAIL] %-12s %v\n", s.Label(), err)
			continue
		}
		var c [5]int
		for _, a := range list {
			c[a.SevRank]++
		}
		fmt.Printf("[OK]   %-12s %4d records  (critical %d · high %d · medium %d · low %d · info %d)  %d ms\n",
			s.Label(), len(list), c[4], c[3], c[2], c[1], c[0], time.Since(t0).Milliseconds())
		for _, t := range res.Truncated {
			fmt.Printf("       WARNING %s\n", t)
		}
		if s.ActionsEnabled() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			m := s.CloseOptions(ctx)
			cancel()
			if m.Error != "" {
				fmt.Printf("       close: %s\n", m.Error)
			} else if len(m.Verdicts) > 0 {
				fmt.Printf("       close: %d analyst verdicts available\n", len(m.Verdicts))
			}
		}
	}
	if failed {
		return fmt.Errorf("at least one source failed")
	}
	return nil
}

func openURL(u string) {
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	case "darwin":
		exec.Command("open", u).Start()
	default:
		exec.Command("xdg-open", u).Start()
	}
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}
