package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Lock the common directory's stable inode, rather than the replaceable state
// file, so linked worktrees and renewals serialize on the same lock.
func lockLease(common string) (*os.File, error) {
	canonical, err := filepath.EvalSymlinks(common)
	if err != nil {
		return nil, fmt.Errorf("resolve common directory: %w", err)
	}
	dir := filepath.Join(canonical, "agm")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lease.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("acquire AGM lease lock: %w", err)
	}
	return f, nil
}

func unlockLease(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
