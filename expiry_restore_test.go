package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan requires generation-safe recovery at the deadline.
func TestExpiryRecoveryKeepsNewerGenerationAndRetries(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	git("config", "--local", "core.sshCommand", "agm __ssh-shim")
	common := filepath.Join(dir, ".git")
	statePath := filepath.Join(common, "agm", "state.json")
	deadline := time.Date(2030, 4, 2, 12, 0, 0, 0, time.UTC)
	st := &State{Mode: "away", Generation: "renewed", ExpiresAt: &deadline,
		Previous:      map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}},
		AppliedValues: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"agm __ssh-shim"}}}}
	if err := saveState(statePath, st); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreExpired(common, "old", deadline); err != nil || restored {
		t.Fatalf("old worker restored renewed state: %v, %v", restored, err)
	}
	if restored, err := restoreExpired(common, "renewed", deadline.Add(-time.Nanosecond)); err != nil || restored {
		t.Fatalf("restored before deadline: %v, %v", restored, err)
	}
	lock := filepath.Join(common, "config.lock")
	if err := os.WriteFile(lock, []byte("git writer"), 0600); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreExpired(common, "renewed", deadline); err == nil || restored {
		t.Fatalf("restored with Git config locked: %v, %v", restored, err)
	}
	if state, err := loadState(statePath); err != nil || state == nil || state.Generation != "renewed" {
		t.Fatalf("recovery journal missing after lock failure: %v", err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreExpired(common, "renewed", deadline); err != nil || !restored {
		t.Fatalf("restore at deadline: %v, %v", restored, err)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored SSH command = %q", got)
	}
	if state, err := loadState(statePath); err != nil || state != nil {
		t.Fatalf("journal remains after successful restore: %v", err)
	}
}
