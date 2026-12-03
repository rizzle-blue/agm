package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

// The approved expiry plan preserves ordered and empty Git config values.
func TestExpirySnapshotPreservesMultilineValues(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	git("config", "--local", "--add", "credential.helper", "")
	git("config", "--local", "--add", "credential.helper", "!helper --label='first\nsecond'")
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	got, err := r.localValues("credential.helper")
	want := PrevValue{Set: true, Values: []string{"", "!helper --label='first\nsecond'"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot = %#v, %v; want %#v", got, err, want)
	}
}
