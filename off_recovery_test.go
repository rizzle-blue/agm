package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan serializes manual off with renewed leases and retries.
func TestExpiryManualOffKeepsRenewalAndRetries(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AGM_CONFIG_DIR", filepath.Join(home, "settings"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	dir := filepath.Join(home, "repo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	git("config", "--local", "core.sshCommand", "agm __ssh-shim")
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	deadline := time.Now().Add(time.Hour)
	st := &State{Mode: "away", Generation: "first", ExpiresAt: &deadline,
		Previous:      map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}},
		AppliedValues: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"agm __ssh-shim"}}}}
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	old, err := loadState(r.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	newer := *st
	newer.Generation = "renewed"
	if err := saveState(r.StatePath(), &newer); err != nil {
		t.Fatal(err)
	}
	current, err := loadState(r.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	if code := doOff(r, old); code != 1 {
		t.Fatalf("stale off exit = %d", code)
	}
	if state, err := loadState(r.StatePath()); err != nil || state == nil || state.Generation != "renewed" {
		t.Fatalf("renewed state lost: %v", err)
	}
	lock := filepath.Join(r.CommonDir, "config.lock")
	if err := os.WriteFile(lock, []byte("git writer"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := doOff(r, current); code != 1 {
		t.Fatalf("off while Git locked = %d", code)
	}
	if state, err := loadState(r.StatePath()); err != nil || state == nil {
		t.Fatalf("journal lost after lock failure: %v", err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if code := doOff(r, current); code != 0 {
		t.Fatalf("off retry = %d", code)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored command = %q", got)
	}
}
