package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The approved deadline plan uses a per-user launch agent with login catch-up.
func TestExpiryLaunchAgentPlist(t *testing.T) {
	if _, err := exec.LookPath("plutil"); err != nil {
		t.Skip("plutil is unavailable")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "app & tools", "agm")
	config := filepath.Join(dir, "home & settings")
	data, err := expiryAgentPlist(exe, config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.plist")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("plutil", "-lint", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("plist lint: %v: %s", err, out)
	}
	for key, want := range map[string]string{
		"Label": expiryAgentLabel, "ProgramArguments.0": exe, "ProgramArguments.1": "__reconcile",
		"EnvironmentVariables.AGM_CONFIG_DIR": config, "StartInterval": "60", "RunAtLoad": "true",
	} {
		cmd := exec.Command("plutil", "-extract", key, "raw", "-o", "-", path)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Fatalf("plist %s = %q, %v; want %q", key, out, err, want)
		}
	}
}
