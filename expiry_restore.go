package main

import (
	"fmt"
	"path/filepath"
	"time"
)

// restoreExpired verifies the generation under the common-directory lock;
// a delayed worker must never restore over a newer activation.
func restoreExpired(common, generation string, now time.Time) (bool, error) {
	lease, err := lockLease(common)
	if err != nil {
		return false, err
	}
	defer unlockLease(lease)
	statePath := filepath.Join(common, "agm", "state.json")
	st, err := loadState(statePath)
	if err != nil || st == nil {
		return false, err
	}
	if generation == "" || st.Generation != generation {
		return false, nil
	}
	if st.Mode != "away" || !st.expired(now) {
		return false, nil
	}
	if err := restoreJournalLocked(common, st); err != nil {
		return false, err
	}
	return true, nil
}

// The caller holds the common-directory lease lock for the complete restore.
func restoreJournalLocked(common string, st *State) error {
	if len(st.AppliedValues) != len(st.Previous) {
		return fmt.Errorf("incomplete restoration journal")
	}
	for key := range st.Previous {
		if _, ok := st.AppliedValues[key]; !ok {
			return fmt.Errorf("incomplete restoration journal for %s", key)
		}
	}
	if err := updateCommonConfig(common, st.Previous, st.AppliedValues, st.PriorValues); err != nil {
		return err
	}
	if err := removeSignerLauncher(st.SignerPath, st.Generation); err != nil {
		return err
	}
	if err := removeSignerLauncher(st.PriorSignerPath, st.PriorGeneration); err != nil {
		return err
	}
	return removeState(filepath.Join(common, "agm", "state.json"))
}
