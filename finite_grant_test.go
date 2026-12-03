package main

import (
	"testing"
	"time"
)

// The approved expiry plan caps finite activation at the signed grant deadline.
func TestExpiryFiniteGrantCapsWindowAndRestoresSSH(t *testing.T) {
	t.Setenv("GIT_CONFIG_PARAMETERS", "")
	t.Setenv("GIT_ASKPASS", "")
	oldInstaller := schedulerInstaller
	schedulerInstaller = func(string, string, string) error { return nil }
	t.Cleanup(func() { schedulerInstaller = oldInstaller })
	r, grant := grantFixture(t)
	terms, err := grant.verified(time.Now(), r)
	if err != nil {
		t.Fatal(err)
	}
	if code := cmdOn(grantOnArgs(r, "--for", "8h"), false); code != 0 {
		t.Fatalf("grant activation exit = %d", code)
	}
	st, err := loadState(r.StatePath())
	if err != nil || st == nil || st.ExpiresAt == nil || !st.ExpiresAt.Equal(terms.ExpiresAt) {
		t.Fatalf("activation did not retain the signed deadline: %v", err)
	}
	if _, err := gitEnv(t, r.Root, "push", "--dry-run", "origin", "HEAD:main"); err != nil {
		t.Fatalf("approved disposable SSH push failed: %v", err)
	}
	deadline := time.Now().Add(-time.Second)
	st.ExpiresAt = &deadline
	if err := saveState(r.StatePath(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := gitEnv(t, r.Root, "push", "--dry-run", "origin", "HEAD:main"); err == nil {
		t.Fatal("expired SSH invocation was accepted")
	}
	if current, err := loadState(r.StatePath()); err != nil || current != nil {
		t.Fatalf("expired lease was not restored: %v", err)
	}
}
