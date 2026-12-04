package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The approved expiry plan blocks expired HTTPS helpers and later helpers on stale routes.
//
// It stays skipped by default: an earlier version of this test inherited host
// Git configuration and printed a real credential, so it runs only on explicit
// request once that incident's containment is verified.
func TestExpiryCredentialStopsGitHelperChain(t *testing.T) {
	if os.Getenv("AGM_CREDENTIAL_TEST") != "1" {
		t.Skip("credential-helper invocation stays paused until containment is verified; set AGM_CREDENTIAL_TEST=1 to run")
	}
	home := sandbox(t)
	// A fresh allowlisted environment keeps host Git configuration and any real
	// credential helper out of this child.
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	t.Setenv("GIT_ASKPASS", "")
	dir := initRepo(t)
	r := mustRepo(t, dir)
	bin := filepath.Join(home, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "credential-called")
	t.Setenv("AGM_TEST_MARKER", marker)
	for _, name := range []string{"gh", "fallback"} {
		script := "#!/bin/sh\nprintf called >> \"$AGM_TEST_MARKER\"\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	helper := "!" + quoteArg(selfPathOverride) + " __credential-shim --state " + quoteArg(r.StatePath()) + " --generation lease"
	for _, args := range [][]string{{"config", "--local", "--add", "credential.helper", ""}, {"config", "--local", "--add", "credential.helper", helper}} {
		if out, err := gitEnv(t, dir, args...); err != nil {
			t.Fatalf("git config: %v: %s", err, out)
		}
	}
	deadline := time.Now().Add(-time.Minute)
	st := &State{Mode: "away", Generation: "lease", ExpiresAt: &deadline,
		Previous:      map[string]PrevValue{"credential.helper": {}},
		AppliedValues: map[string]PrevValue{"credential.helper": {Set: true, Values: []string{"", helper}}}}
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/git", "-C", dir, "-c", "credential.helper=!fallback", "credential", "fill")
	cmd.Env = []string{
		"HOME=" + home,
		"PATH=" + bin + ":/usr/bin:/bin",
		"AGM_CONFIG_DIR=" + filepath.Join(home, ".config", "agm"),
		"AGM_TEST_MARKER=" + marker,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
	}
	cmd.Stdin = strings.NewReader("protocol=https\nhost=github.com\n\n")
	out, err := cmd.CombinedOutput()
	if exitCode(err) != 128 || !strings.Contains(string(out), "rerun") {
		t.Fatalf("credential fill did not refuse with a retry message (exit %d)", exitCode(err))
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("gh or fallback helper ran: %v", err)
	}
	got, err := r.localValues("credential.helper")
	if err != nil || got.Set {
		t.Fatalf("helper not restored: %#v, %v", got, err)
	}
}
