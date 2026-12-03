package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The approved expiry plan binds the literal Git signer to a generation.
func TestExpirySignerLauncherWorksInPathWithSpaces(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "repository with spaces")
	bin := filepath.Join(home, "bin")
	for _, p := range []string{dir, bin} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(home, "keygen-called")
	script := "#!/bin/sh\nprintf called > \"$AGM_SIGNER_MARKER\"\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh-keygen"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + home, "PATH=" + bin + ":/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "AGM_CONFIG_DIR=" + filepath.Join(home, "settings"), "AGM_SIGNER_MARKER=" + marker}
	git := func(args ...string) error {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", dir}, args...)...)
		cmd.Env = env
		return cmd.Run()
	}
	if err := git("init", "-q"); err != nil {
		t.Fatal(err)
	}
	common := filepath.Join(dir, ".git")
	deadline := time.Now().Add(time.Hour)
	if err := saveState(filepath.Join(common, "agm", "state.json"), &State{Mode: "away", Generation: "lease", ExpiresAt: &deadline}); err != nil {
		t.Fatal(err)
	}
	launcher, err := newSignerLauncher(selfPathOverride, "lease", filepath.Join(common, "agm", "signers"))
	if err != nil {
		t.Fatal(err)
	}
	if err := git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "user.signingkey=away.pub", "-c", "gpg.format=ssh", "-c", "gpg.ssh.program="+launcher, "-c", "commit.gpgsign=true", "commit", "--allow-empty", "-m", "test"); err == nil {
		t.Fatal("stand-in keygen unexpectedly signed a commit")
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "called" {
		t.Fatalf("Git did not invoke the generation-bound signer: %v", err)
	}
}
