package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
)

const taskName = "Pyramid"

// taskXML describes the scheduled task that keeps the console running. Task Scheduler's own
// "restart on failure" does not reliably act on a program that exits or crashes, so the task is
// simply started every five minutes and IgnoreNew makes that a no-op while it runs.
func taskXML(exe, cfg, account, when string, now time.Time) string {
	esc := func(s string) string {
		var b strings.Builder
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	trigger, logon := "<LogonTrigger><Enabled>true</Enabled><UserId>"+esc(account)+"</UserId></LogonTrigger>", "InteractiveToken"
	if when == "boot" {
		trigger, logon = "<BootTrigger><Enabled>true</Enabled></BootTrigger>", "Password"
	}
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Keeps the Pyramid console running</Description></RegistrationInfo>
  <Triggers>
    ` + trigger + `
    <TimeTrigger><Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>` + now.Format("2006-01-02T15:04:05") + `</StartBoundary><Enabled>true</Enabled></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>` + esc(account) + `</UserId><LogonType>` + logon + `</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>` + esc(exe) + `</Command><Arguments>` + esc(`-background -config "`+cfg+`"`) + `</Arguments><WorkingDirectory>` + esc(filepath.Dir(cfg)) + `</WorkingDirectory></Exec></Actions>
</Task>
`
}

func schtasks(args ...string) error {
	c := exec.Command("schtasks", args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("schtasks %s: %w", args[0], err)
	}
	return nil
}

// installTask registers and starts the task. when is "logon", or "boot" to run without anyone
// logged on: Windows then asks for the account's password, which only Task Scheduler stores (it is
// needed to open the account's Credential Manager, where the API token is).
func installTask(when, cfg string) error {
	if runtime.GOOS != "windows" {
		return fmt.Errorf("-install-task works on Windows only")
	}
	if when != "logon" && when != "boot" {
		return fmt.Errorf("-install-task takes logon or boot, not %q", when)
	}
	cfg = absPath(cfg)
	if _, err := os.Stat(cfg); err != nil {
		return fmt.Errorf("no config: %w", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "pyramid-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	for _, w := range append([]uint16{0xFEFF}, utf16.Encode([]rune(taskXML(exe, cfg, u.Username, when, time.Now())))...) {
		f.Write([]byte{byte(w), byte(w >> 8)})
	}
	if err := f.Close(); err != nil {
		return err
	}
	args := []string{"/Create", "/F", "/TN", taskName, "/XML", f.Name()}
	if when == "boot" {
		args = append(args, "/RU", u.Username, "/RP", "*")
	}
	if err := schtasks(args...); err != nil {
		return err
	}
	if err := schtasks("/Run", "/TN", taskName); err != nil {
		return err
	}
	fmt.Printf("OK: Pyramid runs in the background and starts at %s. Messages: %s\n", when, logPath(cfg))
	return nil
}

func removeTask() error {
	if runtime.GOOS != "windows" {
		return fmt.Errorf("-remove-task works on Windows only")
	}
	_ = schtasks("/End", "/TN", taskName) // not running is fine
	return schtasks("/Delete", "/F", "/TN", taskName)
}

func logPath(cfg string) string { return filepath.Join(filepath.Dir(absPath(cfg)), "pyramid.log") }

// toBackground sends the output to pyramid.log next to the config (one older file is kept) and
// gives up the console window.
func toBackground(cfg string) error {
	p := logPath(cfg)
	if fi, err := os.Stat(p); err == nil && fi.Size() > 5<<20 {
		os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	os.Stdout, os.Stderr = f, f
	detachConsole(f)
	fmt.Println("---", time.Now().Format(time.RFC3339))
	return nil
}
