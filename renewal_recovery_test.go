package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan keeps renewal recoverable before and after its atomic config update.
func TestExpiryInterruptedRenewalRestoresEitherConfigVersion(t *testing.T) {
	for _, applied := range []string{"agm __ssh-shim --generation old", "agm __ssh-shim --generation new"} {
		t.Run(applied, func(t *testing.T) {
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
			git("config", "--local", "core.sshCommand", applied)
			common := filepath.Join(dir, ".git")
			path := filepath.Join(common, "agm", "state.json")
			deadline := time.Now().Add(time.Hour)
			st := &State{Mode: "away", Generation: "new", ExpiresAt: &deadline, RecoveryPending: true,
				Previous:      map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}},
				PriorValues:   map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"agm __ssh-shim --generation old"}}},
				AppliedValues: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"agm __ssh-shim --generation new"}}}}
			if err := saveState(path, st); err != nil {
				t.Fatal(err)
			}
			if restored, err := restoreExpired(common, "new", time.Now()); err != nil || !restored {
				t.Fatalf("interrupted renewal recovery = %v, %v", restored, err)
			}
			if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
				t.Fatalf("restored SSH command = %q", got)
			}
		})
	}
}
