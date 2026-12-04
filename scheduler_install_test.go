package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The approved deadline plan installs a per-user job for finite leases.
func TestExpiryAgentInstallationUsesDisposableHome(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("launch agents require macOS")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(root, "launchctl.log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$AGM_TEST_LAUNCHCTL_LOG\"\n[ \"$1\" != print ]\n"
	if err := os.WriteFile(filepath.Join(bin, "launchctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("AGM_TEST_LAUNCHCTL_LOG", log)
	home := filepath.Join(root, "home")
	config := filepath.Join(root, "settings")
	exe := filepath.Join(root, "bin", "agm")
	if err := installExpiryAgent(exe, config, home); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "Library", "LaunchAgents", expiryAgentLabel+".plist")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("agent plist: %v", err)
	}
	domain, err := expiryAgentDomain()
	if err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(calls), "bootstrap "+domain+" "+path+"\n") {
		t.Fatalf("launchctl calls = %q, %v", calls, err)
	}
}
