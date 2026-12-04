package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"time"
)

func legacyQuarantineGeneration(st *State) (string, error) {
	data, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16]), nil
}

// Expired legacy HTTPS must lose its direct helper before any other recovery
// step can fail, including reconstruction of unrelated managed keys.
func restoreExpiredLegacy(r *Repo, expected *State, now time.Time) (bool, error) {
	if expected == nil || expected.Mode != "away" || expected.Generation != "" || expected.ExpiresAt == nil || !expected.expired(now) {
		return false, nil
	}
	generation, err := legacyQuarantineGeneration(expected)
	if err != nil {
		return false, err
	}
	if expected.Strategy == "https" {
		if err := quarantineLegacyHTTPS(r, expected, generation); err != nil {
			return false, err
		}
	}
	lease, err := lockLease(r.CommonDir)
	if err != nil {
		return false, err
	}
	defer unlockLease(lease)
	st, err := loadState(r.StatePath())
	if err != nil {
		return false, err
	}
	if !reflect.DeepEqual(expected, st) {
		return false, fmt.Errorf("legacy state changed; retry recovery")
	}
	plan, err := legacyAppliedPlan(r, st)
	if err != nil {
		return false, err
	}
	applied := map[string]PrevValue{}
	for _, write := range plan {
		applied[write.Key] = PrevValue{Set: true, Values: append([]string(nil), write.Values...)}
	}
	pending := *st
	pending.Generation = generation
	pending.AppliedValues = applied
	pending.RecoveryPending = true
	if st.Strategy == "https" {
		const key = "credential.https://github.com.helper"
		legacy := cfgWrite{Key: key, Values: []string{"", "!gh auth git-credential"}, Multi: true}
		bound, _, err := bindFinitePlan([]cfgWrite{legacy}, r.StatePath(), generation, selfPath())
		if err != nil {
			return false, err
		}
		pending.PriorValues = map[string]PrevValue{key: {Set: true, Values: bound[0].Values}}
	}
	if err := saveState(r.StatePath(), &pending); err != nil {
		return false, err
	}
	if err := restoreJournalLocked(r.CommonDir, &pending); err != nil {
		return false, err
	}
	return true, nil
}
