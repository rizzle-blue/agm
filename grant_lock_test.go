package main

import (
	"reflect"
	"testing"
)

// The approved expiry plan serializes grant publication and disarm with lease changes.
func TestExpiryDisarmRespectsLeaseLock(t *testing.T) {
	oldGate := approvalGate
	t.Cleanup(func() { approvalGate = oldGate })
	r, grant := grantFixture(t)
	lock, err := lockLease(r.CommonDir)
	if err != nil {
		t.Fatal(err)
	}
	if code := cmdDisarm([]string{"-C", r.Root}); code != 1 {
		t.Fatalf("disarm while locked = %d, want refusal", code)
	}
	got, err := loadGrant(r)
	if err != nil || !reflect.DeepEqual(got, grant) {
		t.Fatalf("grant changed during lock contention: %v", err)
	}
	if err := unlockLease(lock); err != nil {
		t.Fatal(err)
	}
	if code := cmdDisarm([]string{"-C", r.Root}); code != 0 {
		t.Fatalf("disarm after release = %d", code)
	}
	if got, err := loadGrant(r); err != nil || got != nil {
		t.Fatalf("grant remains after disarm: %v", err)
	}
}
