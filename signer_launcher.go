package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const signerLauncherPrefix = "agm-sign-"

// Git treats gpg.ssh.program as one executable path, so the generation lives
// in a private symlink's basename rather than in command arguments.
func newSignerLauncher(executable, generation, root string) (string, error) {
	if generation == "" || strings.ContainsAny(generation, "/\\ \t\r\n") {
		return "", fmt.Errorf("invalid signer generation")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(root, "agm-signer-")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, signerLauncherPrefix+generation)
	if err := os.Symlink(executable, path); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return path, nil
}

func removeSignerLauncher(path, generation string) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if generation == "" || filepath.Base(path) != signerLauncherPrefix+generation || !strings.HasPrefix(filepath.Base(dir), "agm-signer-") {
		return fmt.Errorf("invalid signer launcher path")
	}
	dirInfo, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("signer launcher directory is not a directory")
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("signer launcher is not a symlink")
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func signerGeneration(argv0 string) string {
	generation, ok := strings.CutPrefix(filepath.Base(argv0), signerLauncherPrefix)
	if !ok {
		return ""
	}
	return generation
}
