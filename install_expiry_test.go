package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan catches up registered legacy leases when installing.
func TestExpiryInstallRecoversRegisteredLegacySSH(t *testing.T) {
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
	deadline := time.Now().Add(-time.Minute)
	st := &State{Mode: "away", Strategy: "ssh", KeyPath: key, ExpiresAt: &deadline,
		Applied: []string{"core.sshCommand"}, Previous: map[string]PrevValue{"core.sshCommand": {Set: true, Values: []string{"ssh -o BatchMode=no"}}}}
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	if err := updateRegistry(func(reg *registry) { reg.put(dir, r.StatePath()) }); err != nil {
		t.Fatal(err)
	}
	if code := cmdInstallExpiry(); code != 0 {
		t.Fatalf("expiry installation exit = %d", code)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored SSH setting = %q", got)
	}
	if state, err := loadState(r.StatePath()); err != nil || state != nil {
		t.Fatalf("legacy recovery journal remains: %v", err)
	}
}
