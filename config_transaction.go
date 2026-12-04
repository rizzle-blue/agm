package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// updateCommonConfig holds Git's config lock while checking and replacing the
// managed keys, so another Git process cannot interleave a write.
func updateCommonConfig(common string, before, applied map[string]PrevValue, alternatives ...map[string]PrevValue) error {
	config := filepath.Join(common, "config")
	lock := config + ".lock"
	f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("acquire git config lock: %w", err)
	}
	defer os.Remove(lock)
	in, err := os.Open(config)
	if err != nil {
		f.Close()
		return err
	}
	mode, err := in.Stat()
	if err == nil {
		_, err = io.Copy(f, in)
	}
	in.Close()
	if err == nil {
		err = f.Chmod(mode.Mode().Perm())
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(before))
	for key := range before {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		out, err := configFileCommand(lock, "--null", "--get-all", key)
		got := PrevValue{}
		if err == nil {
			got.Set = true
			got.Values = strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
		} else if exitCode(err) != 1 {
			return fmt.Errorf("read %s: %w", key, err)
		}
		matches := equalConfigValues(got, before[key]) || equalConfigValues(got, applied[key])
		for _, candidate := range alternatives {
			if value, ok := candidate[key]; ok && equalConfigValues(got, value) {
				matches = true
			}
		}
		if !matches {
			return fmt.Errorf("managed config %s changed since activation", key)
		}
		if equalConfigValues(got, before[key]) {
			continue
		}
		if _, err := configFileCommand(lock, "--unset-all", key); err != nil && exitCode(err) != 5 {
			return fmt.Errorf("unset %s: %w", key, err)
		}
		for _, value := range before[key].Values {
			if _, err := configFileCommand(lock, "--add", key, value); err != nil {
				return fmt.Errorf("restore %s: %w", key, err)
			}
		}
	}
	f, err = os.OpenFile(lock, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(lock, config); err != nil {
		return err
	}
	dir, err := os.Open(common)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func configFileCommand(path string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"config", "--file", path}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && stderr.Len() > 0 {
		return out, errors.Join(err, errors.New(strings.TrimSpace(stderr.String())))
	}
	return out, err
}

func equalConfigValues(a, b PrevValue) bool {
	return a.Set == b.Set && (!a.Set || reflect.DeepEqual(a.Values, b.Values))
}
