package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan requires a blocked stale operation to request recovery.
func TestExpiryShimRestoresAndRefusesStaleOperation(t *testing.T) {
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
	path := filepath.Join(common, "agm", "state.json")
	deadline := time.Now().Add(-time.Minute)
	st := &State{Mode: "away", Generation: "lease", ExpiresAt: &deadline,
		Previous:      map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}},
		AppliedValues: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"agm __ssh-shim"}}}}
	if err := saveState(path, st); err != nil {
		t.Fatal(err)
	}
	state, _, reason := allowAway(path, "ssh")
	if state != nil || !strings.Contains(reason, "rerun") {
		t.Fatalf("expired operation = %#v, %q", state, reason)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("SSH command after recovery = %q", got)
	}
}
