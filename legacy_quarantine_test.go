package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// The approved expiry plan must remove the direct timed gh helper before migration.
func TestExpiryLegacyHTTPSQuarantineReplacesOnlyKnownHelper(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	dir := filepath.Join(home, "repo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	key := "credential.https://github.com.helper"
	git("config", "--local", "--add", key, "")
	git("config", "--local", "--add", key, "!gh auth git-credential")
	git("config", "--local", "user.name", "Independent edit")
	r := &Repo{Root: dir, CommonDir: filepath.Join(dir, ".git")}
	deadline := time.Now().Add(time.Hour)
	st := &State{Mode: "away", Strategy: "https", ExpiresAt: &deadline, Applied: []string{key}, Previous: map[string]PrevValue{key: {}}}
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	expected, err := loadState(r.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	if err := quarantineLegacyHTTPS(r, expected, "quarantine"); err != nil {
		t.Fatal(err)
	}
	got, err := r.localValues(key)
	want := PrevValue{Set: true, Values: []string{"", "!" + quoteArg(selfPathOverride) + " __credential-shim --state " + quoteArg(r.StatePath()) + " --generation 'quarantine'"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy helper was not quarantined: %v", err)
	}
	if value, err := r.localValues("user.name"); err != nil || !reflect.DeepEqual(value.Values, []string{"Independent edit"}) {
		t.Fatalf("unrelated config changed: %v", err)
	}
}
