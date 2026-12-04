package main

import (
	"fmt"
	"reflect"
	"strings"
)

// Legacy HTTPS used gh directly, so replace that route with a rejecting gate
// before recording a new generation; a crash between the writes stays blocked.
func quarantineLegacyHTTPS(r *Repo, expected *State, generation string) error {
	lease, err := lockLease(r.CommonDir)
	if err != nil {
		return err
	}
	defer unlockLease(lease)
	st, err := loadState(r.StatePath())
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(expected, st) || st == nil || st.Strategy != "https" || st.Generation != "" || st.ExpiresAt == nil {
		return fmt.Errorf("legacy HTTPS state changed; retry migration")
	}
	if generation == "" {
		return fmt.Errorf("legacy migration requires a generation")
	}
	const key = "credential.https://github.com.helper"
	found := false
	for _, applied := range st.Applied {
		if strings.EqualFold(applied, key) {
			if found {
				return fmt.Errorf("legacy HTTPS helper is duplicated in the journal")
			}
			found = true
		}
	}
	if _, ok := st.Previous[key]; !found || !ok {
		return fmt.Errorf("legacy HTTPS helper is missing from the journal")
	}
	legacy := cfgWrite{Key: key, Values: []string{"", "!gh auth git-credential"}, Multi: true}
	bound, _, err := bindFinitePlan([]cfgWrite{legacy}, r.StatePath(), generation, selfPath())
	if err != nil {
		return err
	}
	target := map[string]PrevValue{key: {Set: true, Values: bound[0].Values}}
	prior := map[string]PrevValue{key: {Set: true, Values: legacy.Values}}
	if err := updateCommonConfig(r.CommonDir, target, prior); err != nil {
		return err
	}
	return nil
}
