package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
)

const expiryAgentLabel = "io.github.rizzle-blue.agm.expiry"

var schedulerInstaller = installExpiryAgent

// The interval also gives launchd a catch-up opportunity after wake, while
// RunAtLoad handles login and a newly installed agent.
func expiryAgentPlist(executable, configDir string) ([]byte, error) {
	if !filepath.IsAbs(executable) || !filepath.IsAbs(configDir) {
		return nil, fmt.Errorf("scheduler paths must be absolute")
	}
	var exe, config bytes.Buffer
	if err := xml.EscapeText(&exe, []byte(executable)); err != nil {
		return nil, err
	}
	if err := xml.EscapeText(&config, []byte(configDir)); err != nil {
		return nil, err
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + expiryAgentLabel + `</string>
<key>ProgramArguments</key><array><string>` + exe.String() + `</string><string>__reconcile</string></array>
<key>EnvironmentVariables</key><dict><key>AGM_CONFIG_DIR</key><string>` + config.String() + `</string></dict>
<key>RunAtLoad</key><true/>
<key>StartInterval</key><integer>60</integer>
</dict></plist>
`), nil
}

func installExpiryAgent(executable, configDir, home string) error {
	domain, err := expiryAgentDomain()
	if err != nil {
		return err
	}
	data, err := expiryAgentPlist(executable, configDir)
	if err != nil {
		return err
	}
	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, expiryAgentLabel+".plist")
	previous, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	loaded := exec.Command("launchctl", "print", domain+"/"+expiryAgentLabel).Run() == nil
	if loaded && bytes.Equal(previous, data) {
		return nil
	}
	if loaded {
		if out, err := exec.Command("launchctl", "bootout", domain+"/"+expiryAgentLabel).CombinedOutput(); err != nil {
			return fmt.Errorf("stop previous expiry agent: %s: %w", bytes.TrimSpace(out), err)
		}
	}
	f, err := os.CreateTemp(dir, ".agm-expiry-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", domain, path).CombinedOutput(); err != nil {
		return fmt.Errorf("start expiry agent: %s: %w", bytes.TrimSpace(out), err)
	}
	return nil
}

func expiryAgentDomain() (string, error) {
	if runtime.GOOS != "darwin" {
		return "", fmt.Errorf("expiry scheduling requires macOS")
	}
	return "gui/" + strconv.Itoa(os.Getuid()), nil
}
