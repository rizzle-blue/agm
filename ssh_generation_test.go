package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The approved expiry plan prevents old SSH invocations from using a renewed lease.
func TestExpirySSHGenerationBlocksStaleInvocation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AGM_CONFIG_DIR", filepath.Join(home, "settings"))
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "ssh-called")
	t.Setenv("AGM_SSH_MARKER", marker)
	script := "#!/bin/sh\nprintf called >> \"$AGM_SSH_MARKER\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/usr/bin:/bin")
	common := filepath.Join(home, "repository.git")
	if out, err := exec.Command("/usr/bin/git", "init", "--bare", "-q", common).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	path := filepath.Join(common, "agm", "state.json")
	deadline := time.Now().Add(time.Hour)
	st := &State{Mode: "away", Generation: "renewed", ExpiresAt: &deadline}
	if err := saveState(path, st); err != nil {
		t.Fatal(err)
	}
	args := func(generation string) []string {
		return []string{"--state", path, "--generation", generation, "--", "git@github.com", "git-upload-pack", "repository"}
	}
	if code := shimSSH(args("old")); code != 1 {
		t.Fatalf("stale SSH exit = %d", code)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("stale SSH reached the executable: %v", err)
	}
	lock, err := lockLease(common)
	if err != nil {
		t.Fatal(err)
	}
	if code := shimSSH(args("renewed")); code != 1 {
		t.Fatalf("SSH while lease locked = %d", code)
	}
	if err := unlockLease(lock); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("locked SSH reached the executable: %v", err)
	}
	if code := shimSSH(args("renewed")); code != 0 {
		t.Fatalf("current SSH exit = %d", code)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "called" {
		t.Fatalf("current SSH did not reach the executable: %v", err)
	}
}
