package main

import (
	"fmt"
	"reflect"
	"time"
)

// A deterministic quarantine generation makes the gate recoverable after a
// crash before the legacy journal has been replaced.
func migrateActiveLegacy(r *Repo, expected *State, installScheduler bool) error {
	if expected == nil || expected.Mode != "away" || expected.Generation != "" || expected.ExpiresAt == nil || expected.expired(time.Now()) {
		return fmt.Errorf("legacy lease is not active")
	}
	if installScheduler {
		if err := installLeaseScheduler(); err != nil {
			return err
		}
	}
	return withRegistryLock(func(reg *registry) error {
		reg.put(r.Root, r.StatePath())
		if err := reg.save(); err != nil {
			return err
		}
		return migrateActiveLegacyLockedRegistry(r, expected)
	})
}

func migrateActiveLegacyLockedRegistry(r *Repo, expected *State) error {
	quarantine, err := legacyQuarantineGeneration(expected)
	if err != nil {
		return err
	}
	if expected.Strategy == "https" {
		if err := quarantineLegacyHTTPS(r, expected, quarantine); err != nil {
			return err
		}
	}
	legacy, err := legacyAppliedPlan(r, expected)
	if err != nil {
		return err
	}
	generation, err := newLeaseGeneration()
	if err != nil {
		return err
	}
	var desired []cfgWrite
	for _, write := range legacy {
		if expected.Strategy == "https" && write.Key == "commit.gpgsign" && len(write.Values) == 1 && write.Values[0] == "false" {
			continue
		}
		desired = append(desired, write)
	}
	bound, launcher, err := bindFinitePlan(desired, r.StatePath(), generation, selfPath())
	if err != nil {
		if launcher != "" {
			_ = removeSignerLauncher(launcher, generation)
		}
		return err
	}
	defer func() {
		if launcher == "" {
			return
		}
		st, err := loadState(r.StatePath())
		if err == nil && (st == nil || st.Generation != generation) {
			_ = removeSignerLauncher(launcher, generation)
		}
	}()
	lease, err := lockLease(r.CommonDir)
	if err != nil {
		return err
	}
	defer unlockLease(lease)
	current, err := loadState(r.StatePath())
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(expected, current) || current.expired(time.Now()) {
		return fmt.Errorf("legacy lease changed or expired during migration")
	}
	if err := validateLeaseGrant(r, current); err != nil {
		return err
	}
	prior := map[string]PrevValue{}
	for _, write := range legacy {
		prior[write.Key] = PrevValue{Set: true, Values: append([]string(nil), write.Values...)}
	}
	if expected.Strategy == "https" {
		key := "credential.https://github.com.helper"
		old := cfgWrite{Key: key, Values: []string{"", "!gh auth git-credential"}, Multi: true}
		gate, _, err := bindFinitePlan([]cfgWrite{old}, r.StatePath(), quarantine, selfPath())
		if err != nil {
			return err
		}
		prior[key] = PrevValue{Set: true, Values: gate[0].Values}
	}
	target := map[string]PrevValue{}
	for key, value := range current.Previous {
		target[key] = value
	}
	applied := map[string]PrevValue{}
	for _, write := range bound {
		value := PrevValue{Set: true, Values: append([]string(nil), write.Values...)}
		target[write.Key], applied[write.Key] = value, value
	}
	pending := *current
	pending.Generation, pending.SignerPath = generation, launcher
	pending.PriorValues, pending.AppliedValues, pending.RecoveryPending = prior, target, true
	if err := saveState(r.StatePath(), &pending); err != nil {
		return err
	}
	if err := updateCommonConfig(r.CommonDir, target, prior, current.Previous); err != nil {
		return err
	}
	active := pending
	active.Previous = map[string]PrevValue{}
	for key := range applied {
		active.Previous[key] = current.Previous[key]
	}
	active.AppliedValues, active.PriorValues, active.RecoveryPending = applied, nil, false
	return saveState(r.StatePath(), &active)
}
