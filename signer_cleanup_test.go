package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The approved expiry plan cleans generation-specific signing launchers after recovery.
func TestExpiryRecoveryRemovesOnlyItsSignerLaunchers(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TMPDIR", home)
	t.Setenv("HOME", home)
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	common := filepath.Join(home, "repository.git")
	cmd := exec.Command("/usr/bin/git", "init", "--bare", "-q", common)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	old, err := newSignerLauncher(selfPathOverride, "old", filepath.Join(home, "signers"))
	if err != nil {
		t.Fatal(err)
	}
	current, err := newSignerLauncher(selfPathOverride, "new", filepath.Join(home, "signers"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := newSignerLauncher(selfPathOverride, "other", filepath.Join(home, "signers"))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(-time.Minute)
	st := &State{Mode: "away", Generation: "new", PriorGeneration: "old", ExpiresAt: &deadline,
		SignerPath: current, PriorSignerPath: old, Previous: map[string]PrevValue{}, AppliedValues: map[string]PrevValue{}}
	path := filepath.Join(common, "agm", "state.json")
	if err := saveState(path, st); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreExpired(common, "new", time.Now()); err != nil || !restored {
		t.Fatalf("restore = %v, %v", restored, err)
	}
	for _, p := range []string{old, current} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("old signer still exists: %v", err)
		}
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("unrelated signer was removed: %v", err)
	}
}
