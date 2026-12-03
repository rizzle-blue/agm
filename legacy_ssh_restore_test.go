package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan restores legacy finite state through a covered SSH gate.
func TestExpiryLegacySSHRestoresThroughShim(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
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
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	key := filepath.Join(home, "away-key")
	oldSSH := sshWrites(key, r.StatePath())[0].Values[0]
	git("config", "--local", "core.sshCommand", oldSSH)
	deadline := time.Now().Add(-time.Minute)
	st := &State{Mode: "away", Strategy: "ssh", KeyPath: key, ExpiresAt: &deadline,
		Applied: []string{"core.sshCommand"}, Previous: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}}}
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	if state, _, reason := allowAway(r.StatePath(), "ssh"); state != nil || !strings.Contains(reason, "rerun") {
		t.Fatalf("legacy expired SSH did not refuse and request retry: %q", reason)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored SSH setting = %q", got)
	}
	if state, err := loadState(r.StatePath()); err != nil || state != nil {
		t.Fatalf("legacy recovery journal remains: %v", err)
	}
}
