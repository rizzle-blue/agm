package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan keeps interrupted publication fail-closed until recovery.
func TestExpiryPendingPublicationRefusesAndRestores(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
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
	git("config", "--local", "core.sshCommand", "agm __ssh-shim")
	common := filepath.Join(dir, ".git")
	path := filepath.Join(common, "agm", "state.json")
	deadline := time.Now().Add(time.Hour)
	st := &State{Mode: "away", Generation: "lease", ExpiresAt: &deadline, RecoveryPending: true,
		Previous:      map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}},
		AppliedValues: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"agm __ssh-shim"}}}}
	if err := saveState(path, st); err != nil {
		t.Fatal(err)
	}
	if state, _, reason := allowAway(path, "ssh"); state != nil || !strings.Contains(reason, "rerun") {
		t.Fatalf("pending operation was not refused for retry: %q", reason)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored command = %q", got)
	}
}
