package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

// The approved expiry plan must recognize the old direct HTTPS helper before migration.
func TestExpiryLegacyHTTPSPlanReconstructsManagedValues(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := filepath.Join(home, "repo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/git", "-C", dir, "init", "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	keys := []string{"url.https://github.com/.insteadOf", "credential.https://github.com.helper", "commit.gpgsign"}
	st := &State{Mode: "away", Strategy: "https", Applied: keys, Previous: map[string]PrevValue{
		keys[0]: {}, keys[1]: {Set: true, Values: []string{"osxkeychain"}}, keys[2]: {Set: true, Values: []string{"true"}},
	}}
	got, err := legacyAppliedPlan(r, st)
	want := []cfgWrite{
		{Key: keys[0], Values: []string{"git@github.com:"}},
		{Key: keys[1], Values: []string{"", "!gh auth git-credential"}, Multi: true},
		{Key: keys[2], Values: []string{"false"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy plan mismatch: %v", err)
	}
	st.Applied = append(st.Applied, "core.hooksPath")
	st.Previous["core.hooksPath"] = PrevValue{}
	if _, err := legacyAppliedPlan(r, st); err == nil {
		t.Fatal("unknown legacy managed key was accepted")
	}
}
