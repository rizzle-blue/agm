package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan restores the original signer for a native Git commit.
func TestExpiryRestoredGitUsesOriginalSigner(t *testing.T) {
	home := sandbox(t)
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	t.Setenv("GIT_ASKPASS", "")
	t.Setenv("PATH", "/usr/bin:/bin")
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
			t.Fatalf("git %v failed: %v", args, err)
		}
		return string(out)
	}
	git("init", "-q")
	git("config", "--local", "user.name", "Test User")
	git("config", "--local", "user.email", "test@example.invalid")
	signer := filepath.Join(home, "original-signer")
	away := defaultGlobal().AbsKeyPath()
	if err := os.MkdirAll(filepath.Dir(away), 0700); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{signer, away} {
		cmd := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
		if err := cmd.Run(); err != nil {
			t.Fatalf("throwaway key generation: %v", err)
		}
	}
	publicKey, err := os.ReadFile(signer + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(home, "allowed-signers")
	if err := os.WriteFile(allowed, append([]byte("test@example.invalid "), publicKey...), 0600); err != nil {
		t.Fatal(err)
	}
	git("config", "--local", "gpg.format", "ssh")
	git("config", "--local", "gpg.ssh.allowedSignersFile", allowed)
	git("config", "--local", "gpg.ssh.program", "/usr/bin/ssh-keygen")
	git("config", "--local", "user.signingkey", signer)
	git("config", "--local", "commit.gpgsign", "true")
	git("config", "--local", "core.sshCommand", "ssh -o BatchMode=no")
	if code := cmdOn([]string{"-C", dir, "--for", "1h", "--unsigned"}, false); code != 0 {
		t.Fatalf("finite activation exit = %d", code)
	}
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	st, err := loadState(r.StatePath())
	if err != nil || st == nil {
		t.Fatalf("load finite state: %v", err)
	}
	deadline := time.Now().Add(-time.Second)
	st.ExpiresAt = &deadline
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	if err := reconcileExpired(time.Now()); err != nil {
		t.Fatal(err)
	}
	if state, err := loadState(r.StatePath()); err != nil || state != nil {
		t.Fatalf("expiry did not complete restoration: %v", err)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("original SSH command was not restored: %q", got)
	}
	git("commit", "-q", "--allow-empty", "-m", "signed restoration")
	commit := git("cat-file", "commit", "HEAD")
	if !strings.Contains(commit, "gpgsig -----BEGIN SSH SIGNATURE-----") {
		t.Fatal("restored commit lacks an SSH signature")
	}
	verification := git("log", "--show-signature", "--format=%s", "-1")
	if !strings.Contains(verification, "Good \"git\" signature for test@example.invalid") {
		t.Fatalf("restored commit did not verify with the original signer")
	}
	t.Logf("Git verification after restoration: %s", strings.TrimSpace(verification))
	if got := strings.TrimSpace(git("config", "--local", "gpg.ssh.program")); got != "/usr/bin/ssh-keygen" {
		t.Fatalf("original signer was not retained: %q", got)
	}
}
