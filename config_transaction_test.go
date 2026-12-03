package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The approved expiry plan requires atomic restoration and conflict detection.
func TestExpiryRestoreCommonConfigTransaction(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	git("config", "--local", "--add", "credential.helper", "")
	git("config", "--local", "--add", "credential.helper", "!agm credential")
	git("config", "--local", "user.name", "Changed independently")
	common := filepath.Join(dir, ".git")
	before := map[string]PrevValue{"credential.helper": {Set: true, Values: []string{"", "osxkeychain"}}}
	applied := map[string]PrevValue{"credential.helper": {Set: true, Values: []string{"", "!agm credential"}}}
	if err := updateCommonConfig(common, before, applied); err != nil {
		t.Fatal(err)
	}
	if got := git("config", "--null", "--local", "--get-all", "credential.helper"); got != "\x00osxkeychain\x00" {
		t.Fatalf("restored helpers = %q", got)
	}
	if got := strings.TrimSpace(git("config", "--local", "user.name")); got != "Changed independently" {
		t.Fatalf("unrelated value = %q", got)
	}
	git("config", "--local", "--replace-all", "credential.helper", "custom")
	if err := updateCommonConfig(common, before, applied); err == nil {
		t.Fatal("expected a conflict")
	}
	if got := strings.TrimSpace(git("config", "--local", "credential.helper")); got != "custom" {
		t.Fatalf("conflicting value changed: %q", got)
	}
	lock := filepath.Join(common, "config.lock")
	if err := os.WriteFile(lock, []byte("other writer"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := updateCommonConfig(common, before, applied); err == nil {
		t.Fatal("expected Git lock contention")
	}
	if got, err := os.ReadFile(lock); err != nil || string(got) != "other writer" {
		t.Fatalf("other writer's lock changed: %q, %v", got, err)
	}
}
