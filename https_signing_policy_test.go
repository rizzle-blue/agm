package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The approved expiry plan preserves the original signer when no away key exists.
func TestExpiryHTTPSPlanPreservesSigningWithoutAwayKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	dir := filepath.Join(home, "repo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/git", "-C", dir, "init", "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	plan, err := buildPlan(planOptions{strategy: "https", keyPath: filepath.Join(home, "missing-key"), statePath: r.StatePath(), finite: true}, r)
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range plan {
		switch write.Key {
		case "commit.gpgsign", "user.signingkey", "gpg.ssh.program", "gpg.format":
			t.Fatalf("finite HTTPS plan changes original signing setting %q", write.Key)
		}
	}
}
