package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan journals before publishing finite away configuration.
func TestExpiryFinitePublicationAndInterruptedRenewal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", "/usr/bin:/bin")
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
	git("config", "--local", "core.sshCommand", "ssh -o BatchMode=no")
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	deadline := time.Now().Add(time.Hour)
	first := &State{Mode: "away", Generation: "old", ExpiresAt: &deadline}
	oldPlan := []cfgWrite{{Key: "core.sshCommand", Values: []string{"agm __ssh-shim --generation old"}}}
	if err := publishFiniteLease(r, nil, first, oldPlan); err != nil {
		t.Fatal(err)
	}
	active, err := loadState(r.StatePath())
	if err != nil || active == nil || active.RecoveryPending || active.Generation != "old" {
		t.Fatalf("initial state: %#v, %v", active, err)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != oldPlan[0].Values[0] {
		t.Fatalf("initial config = %q", got)
	}
	next := &State{Mode: "away", Generation: "new", ExpiresAt: &deadline}
	newPlan := []cfgWrite{{Key: "core.sshCommand", Values: []string{"agm __ssh-shim --generation new"}}}
	if err := publishFiniteLease(r, nil, next, newPlan); err == nil {
		t.Fatal("activation accepted stale expected state")
	}
	lock := filepath.Join(r.CommonDir, "config.lock")
	if err := os.WriteFile(lock, []byte("git writer"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishFiniteLease(r, active, next, newPlan); err == nil {
		t.Fatal("renewal succeeded despite Git config lock")
	}
	pending, err := loadState(r.StatePath())
	if err != nil || pending == nil || !pending.RecoveryPending || pending.Generation != "new" {
		t.Fatalf("interrupted renewal did not retain its journal: %v", err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreExpired(r.CommonDir, "new", time.Now()); err != nil || !restored {
		t.Fatalf("recover interrupted renewal: %v, %v", restored, err)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored config = %q", got)
	}
}
