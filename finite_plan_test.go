package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The approved expiry plan binds SSH, signing and HTTPS gates to each lease.
func TestExpiryFinitePlanBindsEveryGate(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TMPDIR", home)
	state := filepath.Join(home, "repo with spaces", ".git", "agm", "state.json")
	plan := append(sshWrites(filepath.Join(home, "away-key"), state),
		cfgWrite{Key: "credential.https://github.com.helper", Values: []string{"", "!gh auth git-credential"}, Multi: true},
		cfgWrite{Key: "gpg.ssh.program", Values: []string{selfPathOverride}})
	bound, launcher, err := bindFinitePlan(plan, state, "lease-123", selfPathOverride)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(filepath.Dir(launcher))
	if !strings.Contains(bound[0].Values[0], " --generation 'lease-123' -- ") {
		t.Fatalf("SSH plan lacks generation: %q", bound[0].Values[0])
	}
	wantHelper := "!" + quoteArg(selfPathOverride) + " __credential-shim --state " + quoteArg(state) + " --generation 'lease-123'"
	if len(bound[1].Values) != 2 || bound[1].Values[0] != "" || bound[1].Values[1] != wantHelper {
		t.Fatalf("credential plan did not install the generation-bound gate")
	}
	if bound[2].Values[0] != launcher || signerGeneration(launcher) != "lease-123" {
		t.Fatalf("signer path does not carry the generation")
	}
	if target, err := os.Readlink(launcher); err != nil || target != selfPathOverride {
		t.Fatalf("signer launcher target = %q, %v", target, err)
	}
	if plan[1].Values[1] != "!gh auth git-credential" {
		t.Fatal("binding mutated the input plan")
	}
}
