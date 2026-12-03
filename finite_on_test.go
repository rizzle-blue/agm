package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan journals finite activation before restoring Git at expiry.
func TestExpiryFiniteActivationAndReconciliation(t *testing.T) {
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
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	git("config", "--local", "core.sshCommand", "ssh -o BatchMode=no")
	key := defaultGlobal().AbsKeyPath()
	if err := os.MkdirAll(filepath.Dir(key), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("throwaway key: %v: %s", err, out)
	}
	if code := cmdOn([]string{"-C", dir, "--for", "1h", "--unsigned"}, false); code != 0 {
		t.Fatalf("finite activation exit = %d", code)
	}
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	st, err := loadState(r.StatePath())
	if err != nil || st == nil || st.Generation == "" || st.RecoveryPending || st.ExpiresAt == nil {
		t.Fatalf("finite activation state is incomplete: %v", err)
	}
	if got := git("config", "--local", "core.sshCommand"); !strings.Contains(got, "--generation '"+st.Generation+"'") {
		t.Fatal("SSH configuration does not carry the active generation")
	}
	deadline := time.Now().Add(-time.Second)
	st.ExpiresAt = &deadline
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	if err := reconcileExpired(time.Now()); err != nil {
		t.Fatalf("reconcile expired lease: %v", err)
	}
	if got := strings.TrimSpace(git("config", "--local", "core.sshCommand")); got != "ssh -o BatchMode=no" {
		t.Fatalf("restored SSH setting = %q", got)
	}
	if st, err := loadState(r.StatePath()); err != nil || st != nil {
		t.Fatalf("recovery journal remains after reconciliation: %v", err)
	}
}
