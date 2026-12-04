package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Reconciliation starts from the common directory recorded in the registry:
// the worktree that activated the lease may have been removed.
func reconcileExpired(now time.Time) error {
	reg, err := readRegistry()
	if err != nil {
		return err
	}
	var failures int
	for _, entry := range reg.Repos {
		st, err := loadState(entry.State)
		if err != nil {
			fmt.Fprintf(os.Stderr, "agm: reconcile %s: %v\n", entry.Repo, err)
			failures++
			continue
		}
		if st == nil || st.Mode != "away" || st.ExpiresAt == nil {
			continue
		}
		if st.Generation == "" && !st.expired(now) {
			if err := migrateActiveLegacy(repoFromStatePath(entry.State), st, false); err != nil {
				fmt.Fprintf(os.Stderr, "agm: migrate %s: %v\n", entry.Repo, err)
				failures++
			}
			continue
		}
		if !st.expired(now) {
			continue
		}
		if st.Generation == "" {
			if _, err := restoreExpiredLegacy(repoFromStatePath(entry.State), st, now); err != nil {
				fmt.Fprintf(os.Stderr, "agm: reconcile %s: %v\n", entry.Repo, err)
				failures++
			}
			continue
		}
		common := filepath.Dir(filepath.Dir(entry.State))
		if _, err := restoreExpired(common, st.Generation, now); err != nil {
			fmt.Fprintf(os.Stderr, "agm: reconcile %s: %v\n", entry.Repo, err)
			failures++
		}
	}
	if failures != 0 {
		return fmt.Errorf("%d lease(s) could not be reconciled", failures)
	}
	return nil
}

func cmdReconcile() int {
	if err := reconcileExpired(time.Now()); err != nil {
		return 1
	}
	return 0
}
