package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The approved expiry plan needs the scheduler to retain concurrent repositories.
func TestExpiryRegistryRejectsLockContentionAndCorruption(t *testing.T) {
	root := t.TempDir()
	t.Setenv("AGM_CONFIG_DIR", root)
	if err := updateRegistry(func(r *registry) { r.put("/work/first", "/work/first/.git/agm/state.json") }); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(root, "registry.lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := updateRegistry(func(r *registry) { r.put("/work/second", "/work/second/.git/agm/state.json") }); err == nil {
		t.Fatal("registry update ignored another writer's lock")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := updateRegistry(func(r *registry) { r.put("/work/second", "/work/second/.git/agm/state.json") }); err != nil {
		t.Fatal(err)
	}
	r, err := readRegistry()
	if err != nil || len(r.Repos) != 2 || r.Repos[0].Repo != "/work/first" || r.Repos[1].Repo != "/work/second" {
		t.Fatalf("registry entries = %#v, %v", r, err)
	}
	path := filepath.Join(root, "registry.json")
	if err := os.WriteFile(path, []byte("invalid JSON\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := updateRegistry(func(r *registry) { r.put("/work/third", "/work/third/.git/agm/state.json") }); err == nil {
		t.Fatal("registry update overwrote invalid state")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "invalid JSON\n" {
		t.Fatalf("corrupt registry changed: %v", err)
	}
}
