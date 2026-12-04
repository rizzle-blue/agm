package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved deadline plan reconciles using the common directory even if a worktree is gone.
func TestExpiryReconcileWithoutOriginalWorktree(t *testing.T) {
	root := t.TempDir()
	t.Setenv("AGM_CONFIG_DIR", filepath.Join(root, "settings"))
	common := filepath.Join(root, "repository.git")
	cmd := exec.Command("git", "init", "--bare", "-q", common)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	cmd = exec.Command("git", "--git-dir", common, "config", "core.sshCommand", "agm __ssh-shim")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git config: %v: %s", err, out)
	}
	deadline := time.Now().Add(-time.Minute)
	path := filepath.Join(common, "agm", "state.json")
	state := &State{Mode: "away", Generation: "lease", ExpiresAt: &deadline,
		Previous:      map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}},
		AppliedValues: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"agm __ssh-shim"}}}}
	if err := saveState(path, state); err != nil {
		t.Fatal(err)
	}
	reg := &registry{}
	reg.put(filepath.Join(root, "removed-worktree"), path)
	if err := reg.save(); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"__reconcile"}); code != 0 {
		t.Fatalf("reconcile exit = %d", code)
	}
	cmd = exec.Command("git", "--git-dir", common, "config", "core.sshCommand")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ssh -o BatchMode=no" {
		t.Fatalf("restored SSH config = %q, %v", out, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("recovery journal remains: %v", err)
	}
}
