package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The approved expiry plan must not report its own generation-bound config as drift.
func TestExpiryDoctorAcceptsGenerationBoundConfig(t *testing.T) {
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
			t.Fatalf("git %v failed", args)
		}
		return string(out)
	}
	git("init", "-q")
	git("config", "--local", "core.sshCommand", "ssh -o BatchMode=no")
	key := defaultGlobal().AbsKeyPath()
	if err := os.MkdirAll(filepath.Dir(key), 0700); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).Run(); err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(home, ".config", "git", "allowed_signers")
	if err := os.MkdirAll(filepath.Dir(allowed), 0700); err != nil {
		t.Fatal(err)
	}
	publicKey, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowed, append([]byte("test@example.com "), publicKey...), 0600); err != nil {
		t.Fatal(err)
	}
	if code := cmdOn([]string{"-C", dir, "--for", "1h", "--unsigned"}, false); code != 0 {
		t.Fatalf("finite activation exit = %d", code)
	}
	if code := cmdDoctor([]string{"-C", dir, "--offline"}); code != 0 {
		t.Fatalf("doctor reported drift for its own finite configuration")
	}
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	st, err := loadState(r.StatePath())
	if err != nil || st == nil || !strings.Contains(git("config", "--local", "core.sshCommand"), st.Generation) {
		t.Fatal("finite config does not carry its generation")
	}
}
