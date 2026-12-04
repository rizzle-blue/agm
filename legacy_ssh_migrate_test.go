package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan migrates a finite legacy lease without extending it.
func TestExpiryActiveLegacySSHMigrationPreservesDeadline(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AGM_CONFIG_DIR", filepath.Join(home, "settings"))
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	oldInstaller := schedulerInstaller
	schedulerInstaller = func(string, string, string) error { return nil }
	t.Cleanup(func() { schedulerInstaller = oldInstaller })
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
	git("config", "--local", "core.sshCommand", sshWrites(key, r.StatePath())[0].Values[0])
	deadline := time.Now().Add(time.Hour).UTC().Round(0)
	st := &State{Mode: "away", Strategy: "ssh", KeyPath: key, ExpiresAt: &deadline,
		Applied: []string{"core.sshCommand"}, Previous: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}}}
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	expected, err := loadState(r.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateActiveLegacy(r, expected, true); err != nil {
		t.Fatal(err)
	}
	active, err := loadState(r.StatePath())
	if err != nil || active == nil || active.Generation == "" || active.RecoveryPending || !active.ExpiresAt.Equal(deadline) {
		t.Fatalf("migrated state incomplete or deadline changed: %v", err)
	}
	if got := git("config", "--local", "core.sshCommand"); !strings.Contains(got, "--generation '"+active.Generation+"'") {
		t.Fatal("migrated SSH command lacks its generation")
	}
	if restored, err := restoreExpired(r.CommonDir, active.Generation, deadline); err != nil || !restored {
		t.Fatalf("restore migrated lease: %v, %v", restored, err)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored setting = %q", got)
	}
}
