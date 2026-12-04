package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The approved expiry plan binds signing shims to the activation generation.
func TestExpirySignerLauncherBlocksStaleGeneration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TMPDIR", home)
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "keygen-called")
	script := "#!/bin/sh\nprintf called >> \"$AGM_SIGNER_MARKER\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, "repo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/git", "-C", dir, "init", "-q")
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	path := filepath.Join(dir, ".git", "agm", "state.json")
	deadline := time.Now().Add(time.Hour)
	if err := saveState(path, &State{Mode: "away", Generation: "renewed", ExpiresAt: &deadline}); err != nil {
		t.Fatal(err)
	}
	old, err := newSignerLauncher(selfPathOverride, "old", filepath.Join(home, "signers"))
	if err != nil {
		t.Fatal(err)
	}
	current, err := newSignerLauncher(selfPathOverride, "renewed", filepath.Join(home, "signers"))
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + home, "TMPDIR=" + home, "PATH=" + bin + ":/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "AGM_CONFIG_DIR=" + filepath.Join(home, "settings"), "AGM_SIGNER_MARKER=" + marker}
	invoke := func(executable string, args ...string) error {
		cmd := exec.Command(executable, args...)
		cmd.Dir = dir
		cmd.Env = env
		return cmd.Run()
	}
	if err := invoke(old, "-Y", "sign", "-n", "git", "-f", "away.pub"); err == nil {
		t.Fatal("stale signing invocation succeeded")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("stale signing reached keygen: %v", err)
	}
	if err := invoke(current, "-Y", "sign", "-n", "git", "-f", "away.pub"); err != nil {
		t.Fatalf("current signing failed: %v", err)
	}
	if err := invoke(old, "-Y", "verify"); err != nil {
		t.Fatalf("verification with an old launcher failed: %v", err)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "calledcalled" {
		t.Fatalf("expected current signing and verification: %v", err)
	}
}
