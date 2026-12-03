package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The approved expiry plan requires finite away operations to fail closed.
func TestExpiryFiniteStateWithoutDeadlineIsBlocked(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	common := filepath.Join(home, "repository.git")
	if out, err := exec.Command("/usr/bin/git", "init", "--bare", "-q", common).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	path := filepath.Join(common, "agm", "state.json")
	if err := saveState(path, &State{Mode: "away", Generation: "finite-lease"}); err != nil {
		t.Fatal(err)
	}
	st, _, reason := allowAway(path, "ssh")
	if st != nil || !strings.Contains(reason, "no deadline") {
		t.Fatalf("finite state without deadline was accepted: %q", reason)
	}
}
