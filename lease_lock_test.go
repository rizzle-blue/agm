package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The approved expiry plan requires linked worktrees to share a lease lock.
func TestExpiryLeaseLockCanonicalDirectory(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "--bare", "-q", filepath.Join(dir, "repository.git"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	common := filepath.Join(dir, "repository.git")
	alias := filepath.Join(dir, "linked-common")
	if err := os.Symlink(common, alias); err != nil {
		t.Fatal(err)
	}
	lock, err := lockLease(common)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := lockLease(alias); err == nil {
		unlockLease(other)
		unlockLease(lock)
		t.Fatal("a second lease lock succeeded through the linked path")
	}
	if err := unlockLease(lock); err != nil {
		t.Fatal(err)
	}
	retry, err := lockLease(alias)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	if err := unlockLease(retry); err != nil {
		t.Fatal(err)
	}
}
